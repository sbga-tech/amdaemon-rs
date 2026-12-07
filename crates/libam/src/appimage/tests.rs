use std::fs;

use crate::config::AmConfig;

use super::icf::{build, record};
use super::*;
use crate::mock::SimBackend;
use crate::module::EventQueue;
use crate::nvram::NvramContext;
use crate::registry_keys::MOUNT_KEY;
use backend::mock::SimClock;
use backend::{Backend, RegValue};

struct Rig {
    root: tempfile::TempDir,
    backend: Backend,
    clock: SimClock,
    events: EventQueue,
    config: AmConfig,
    nvram: NvramContext,
    images: AppImage,
}

fn rig() -> Rig {
    let root = tempfile::tempdir().unwrap();
    let (backend, sim) = SimBackend::new(root.path());
    sim.registry.set(MOUNT_KEY, "AMFS", RegValue::Text(r"Y:\".to_owned()));
    sim.registry.set(MOUNT_KEY, "APPDATA", RegValue::Text(r"Z:\".to_owned()));
    Rig {
        root,
        backend,
        clock: sim.clock,
        events: EventQueue::default(),
        config: AmConfig::default(),
        nvram: NvramContext::new(),
        images: AppImage::new(),
    }
}

impl Rig {
    fn write_icf(&self, bytes: &[u8]) {
        let path = self.root.path().join("y/ICF1");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn start(&mut self) {
        let mut cx = Cx {
            backend: &mut self.backend,
            clock: &self.clock,
            events: &mut self.events,
            config: &self.config,
            nvram: &self.nvram,
        };
        self.images.initialize(&mut cx);
        self.images.update(&mut cx);
    }
}

const TIME: (u16, u8, u8, u8, u8, u8) = (2024, 5, 20, 12, 30, 15);

#[test]
fn applications_are_listed_by_ascending_version_and_the_highest_is_current() {
    let mut rig = rig();
    rig.write_icf(&build(&[
        record(2, 1, 1, [3, 2, 1, 0], TIME),
        record(2, 1, 1, [0, 1, 1, 0], TIME),
        record(2, 1, 1, [1, 0, 2, 0], TIME),
        // A record whose status is not 2 is not installed.
        record(1, 1, 1, [0, 0, 9, 0], TIME),
    ]));
    rig.start();
    assert!(rig.images.is_ready());
    assert_eq!(rig.images.app_count(), 3);
    let versions: Vec<u32> = (0..3).map(|index| rig.images.app_at(index).unwrap().version).collect();
    assert_eq!(versions, [0x0001_0100, 0x0001_0203, 0x0002_0001]);
    assert_eq!(rig.images.current_app().unwrap().version, 0x0002_0001);
    // `Tm::year` counts from 1900.
    assert_eq!(rig.images.current_app().unwrap().creation.year, 124);
}

#[test]
fn a_missing_index_file_is_an_empty_catalogue() {
    let mut rig = rig();
    fs::create_dir(rig.root.path().join("y")).unwrap();
    fs::create_dir(rig.root.path().join("z")).unwrap();
    rig.start();
    assert!(rig.images.is_ready());
    assert!(rig.images.error_cell().is_empty());
    assert_eq!(rig.images.app_count(), 0);
    assert!(rig.images.current_app().is_none());
}

#[test]
fn a_missing_mount_directory_is_not_an_empty_catalogue() {
    let mut rig = rig();
    rig.start();
    assert_eq!(rig.images.error_cell().get(), Some((4105, 0)));
    assert!(rig.images.current_app().is_none());
    assert!(!rig.root.path().join("y").exists());
}

#[test]
fn a_damaged_index_file_latches_error_4105() {
    let mut rig = rig();
    rig.write_icf(&[0x5A; 40]);
    rig.start();
    // State 3 (failed) still counts as "done" for allReady; the latched error tells the difference.
    assert_eq!(rig.images.error_cell().get(), Some((4105, 0)));
    assert!(rig.images.current_app().is_none());
}

#[test]
fn a_restart_rebuilds_the_catalogue_without_reading_the_file_again() {
    let mut rig = rig();
    rig.write_icf(&build(&[record(2, 1, 1, [3, 2, 1, 0], TIME)]));
    rig.start();
    assert_eq!(rig.images.app_count(), 1);
    fs::remove_file(rig.root.path().join("y/ICF1")).unwrap();
    rig.images.restart();
    assert!(!rig.images.is_ready());
    assert_eq!(rig.images.app_count(), 0);
    let mut cx = Cx {
        backend: &mut rig.backend,
        clock: &rig.clock,
        events: &mut rig.events,
        config: &rig.config,
        nvram: &rig.nvram,
    };
    rig.images.update(&mut cx);
    assert_eq!(rig.images.app_count(), 1);
}

#[test]
fn tailed_icfs_load_and_preserve_opaque_header_bytes_on_rewrite() {
    use crate::network::deliver_icf::Icf;
    use crate::network::deliver_image::{aes_cbc_decrypt, aes_cbc_encrypt, crc32};

    let descriptor = record(2, 1, 1, [3, 2, 1, 0], TIME);
    for tail in [1, 7, 16, 63] {
        let mut bytes = build(&[descriptor]);
        aes_cbc_decrypt(&mut bytes).unwrap();
        bytes[8..16].copy_from_slice(b"opaque!!");
        let size = (bytes.len() + tail) as u32;
        bytes[4..8].copy_from_slice(&size.to_le_bytes());
        let crc = crc32(&bytes[4..]);
        bytes[..4].copy_from_slice(&crc.to_le_bytes());
        aes_cbc_encrypt(&mut bytes).unwrap();
        bytes.extend(std::iter::repeat_n(0xA5, tail));

        let catalogue = Icf::decode(&bytes).unwrap();
        assert_eq!(super::icf::parse(bytes.clone()).unwrap(), [descriptor]);
        let rewritten = Icf::decode(&catalogue.encode()).unwrap();
        assert_eq!(&rewritten.header[8..16], b"opaque!!");
        assert_eq!(rewritten.records[0].0, descriptor);
        let mut rig = rig();
        rig.write_icf(&bytes);
        rig.start();
        assert!(rig.images.error_cell().is_empty());
        assert_eq!(rig.images.app_count(), 1);
    }
}

#[test]
fn oversized_valid_size_icf_is_terminal_without_backup_recovery() {
    const CHILD: &str = "AMDAEMON_RS_TEST_OVERSIZED_ICF";
    if std::env::var_os(CHILD).is_some() {
        let mut rig = rig();
        rig.write_icf(&build(&vec![record(2, 1, 1, [3, 2, 1, 0], TIME); 513]));
        fs::write(rig.root.path().join("y/ICF2"), build(&[])).unwrap();
        rig.start();
        panic!("oversized ICF unexpectedly recovered");
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("appimage::tests::oversized_valid_size_icf_is_terminal_without_backup_recovery")
        .arg("--nocapture")
        .env(CHILD, "1")
        .status()
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(6));
    }
    #[cfg(not(unix))]
    assert!(!status.success());
}

#[test]
fn delivery_initialization_does_not_create_a_missing_normal_catalogue() {
    let mut rig = rig();
    fs::create_dir(rig.root.path().join("y")).unwrap();
    fs::create_dir(rig.root.path().join("z")).unwrap();
    assert_eq!(crate::network::deliver_fetcher::Fetcher::new(0, &mut rig.backend).unwrap_err(), -5);
    assert!(!rig.root.path().join("y/ICF1").exists());
}

#[test]
fn merged_patch_catalogue_prunes_withdrawn_background_and_remains_readable() {
    use crate::network::deliver_icf::{Icf, IcfRecord, STATUS_INSTALLED, STATUS_PENDING, STATUS_WAITING};
    let time = record(2, 1, 1, [3, 2, 1, 0], TIME)[0x24..0x2C].try_into().unwrap();
    let app = IcfRecord::new(STATUS_INSTALLED, 1, 1, 0, 0x0001_0203, time);
    let os = IcfRecord::new(STATUS_INSTALLED, 1, 0, 0, 0x0002_0304, time);
    let withdrawn = IcfRecord::new(STATUS_INSTALLED, 2, 2, 0, u32::from_le_bytes(*b"ABCD"), time);
    let mut target = Icf { game_id: *b"SDEZ", hardware: *b"AAV", records: vec![app, os, withdrawn], ..Icf::default() };
    let mut patch = IcfRecord::new(STATUS_INSTALLED, 2, 1, 1, 0x0001_0204, time);
    patch.0[44..48].copy_from_slice(&os.version().to_le_bytes());
    patch.0[48..52].copy_from_slice(&app.version().to_le_bytes());
    patch.0[52..60].copy_from_slice(&time);
    let mut existing_app = app;
    existing_app.set_status(STATUS_WAITING);
    let mut existing_os = os;
    existing_os.set_status(STATUS_WAITING);
    let source =
        Icf { game_id: *b"SDEZ", hardware: *b"AAV", records: vec![existing_app, existing_os, patch], ..Icf::default() };
    target.merge(&source).unwrap();
    assert_eq!(target.records.len(), 3);
    assert!(!target.records.iter().any(|record| record.kind() == 2));
    assert!(target.records.iter().any(|record| record.matches_descriptor(&patch) && record.status() == STATUS_PENDING));
    let mut rig = rig();
    rig.write_icf(&target.encode());
    rig.start();
    assert!(rig.images.is_ready());
    assert_eq!(rig.images.app_count(), 1);
    assert!(rig.images.os_at(0).is_some());
    assert!(rig.images.os_at(1).is_none());
}
