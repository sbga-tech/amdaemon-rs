//! Scripted delivery and ABaaS HTTP. Curl handles can stay pending across frames and cancel on drop.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::{CurlHttpClient, CurlRequest, HttpClient, HttpError, HttpRequest, HttpResponse, HttpTransfer};

#[derive(Debug, Default)]
struct SimHttpState {
    requests: Vec<HttpRequest>,
    curl_requests: Vec<CurlRequest>,
    curl_paused: bool,
    delivery_paused: bool,
    answers: VecDeque<Result<HttpResponse, HttpError>>,
}

/// Scripted HTTP client: answers queued with [`SimHttp::push_answer`] are returned in order; a request with no
/// queued answer fails with [`HttpError::Connect`]. Every request is recorded.
#[derive(Debug, Clone, Default)]
pub struct SimHttp {
    state: Rc<RefCell<SimHttpState>>,
}

impl SimHttp {
    /// A client with no scripted answers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues the answer to the next request.
    pub fn push_answer(&self, answer: Result<HttpResponse, HttpError>) {
        self.state.borrow_mut().answers.push_back(answer);
    }

    /// Every request made so far.
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.state.borrow().requests.clone()
    }

    /// Every curl-style request started so far; delivery requests remain in [`Self::requests`].
    pub fn curl_requests(&self) -> Vec<CurlRequest> {
        self.state.borrow().curl_requests.clone()
    }

    /// Holds or releases curl completions, representing a server which has not finished its response.
    pub fn pause_curl(&self, paused: bool) {
        self.state.borrow_mut().curl_paused = paused;
    }

    /// Holds delivery completions across frames, independent of the ABaaS transport.
    pub fn pause_delivery(&self, paused: bool) {
        self.state.borrow_mut().delivery_paused = paused;
    }
}

impl HttpClient for SimHttp {
    fn request(&mut self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let mut state = self.state.borrow_mut();
        state.requests.push(request.clone());
        state.answers.pop_front().unwrap_or(Err(HttpError::Connect))
    }

    fn start(
        &mut self,
        request: HttpRequest,
        _options: crate::http::DeliveryOptions,
    ) -> Result<Box<dyn HttpTransfer>, HttpError> {
        let mut state = self.state.borrow_mut();
        state.requests.push(request);
        let answer = state.answers.pop_front().unwrap_or(Err(HttpError::Connect));
        Ok(Box::new(SimTransfer { state: Rc::clone(&self.state), answer: Some(answer), delivery: true }))
    }
}

#[derive(Debug)]
struct SimTransfer {
    state: Rc<RefCell<SimHttpState>>,
    answer: Option<Result<HttpResponse, HttpError>>,
    delivery: bool,
}

impl HttpTransfer for SimTransfer {
    fn poll(&mut self) -> Option<Result<HttpResponse, HttpError>> {
        let state = self.state.borrow();
        if if self.delivery { state.delivery_paused } else { state.curl_paused } { None } else { self.answer.take() }
    }

    fn cancel(&mut self) {
        self.answer = None;
    }
}

impl Drop for SimTransfer {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl CurlHttpClient for SimHttp {
    fn start(&mut self, request: CurlRequest) -> Result<Box<dyn HttpTransfer>, HttpError> {
        let mut state = self.state.borrow_mut();
        state.curl_requests.push(request);
        let answer = state.answers.pop_front().unwrap_or(Err(HttpError::Connect));
        Ok(Box::new(SimTransfer { state: Rc::clone(&self.state), answer: Some(answer), delivery: false }))
    }
}
