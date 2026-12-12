use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

pub fn request_text(request: &[u8]) -> (String, String) {
    let split = request.windows(4).position(|window| window == b"\r\n\r\n").expect("header end");
    let header = String::from_utf8_lossy(&request[..split]).into_owned();
    let body = std::str::from_utf8(&request[split + 4..]).expect("base64 body");
    let packed = STANDARD.decode(body).expect("base64");
    let mut text = String::new();
    ZlibDecoder::new(packed.as_slice()).read_to_string(&mut text).expect("zlib");
    (header, text)
}

pub fn answer(request: &[u8]) -> Vec<u8> {
    let (_, text) = request_text(request);
    let token = text.split('&').find_map(|pair| pair.strip_prefix("token=")).expect("token").trim_end();
    let body = format!(
        "stat=1&uri=http://naominet.jp/&host=naominet.jp&place_id=1234&name=Test%20Shop%F0%9F%90%A7&nickname=Shop%23Second&region0=-7\
         &region_name0=Tokyo&region_name1=&region_name2=&region_name3=&country=JPN&allnet_id=4294967295\
         &client_timezone=+0900&utc_time=2024-05-14T07:00:00Z&setting=&res_ver=3&token={token}&\r\n"
    );
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body.as_bytes()).expect("deflate");
    let packed = STANDARD.encode(encoder.finish().expect("deflate"));
    format!("HTTP/1.0 200 OK\r\nPragma: DFI\r\nContent-Length: {}\r\n\r\n{packed}\r\n", packed.len() + 2).into_bytes()
}
