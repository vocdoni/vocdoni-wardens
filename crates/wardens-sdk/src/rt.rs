//! Runtime shims, so the verifier builds natively (tokio) and on wasm32 (the browser's event
//! loop, one thread, no tokio runtime or timer).
use std::future::Future;
use std::time::Duration;

use crate::error::SdkError;

/// A spawned task's result; dropping the task aborts it.
pub(crate) struct Task<T> {
    #[cfg(not(target_arch = "wasm32"))]
    handle: tokio::task::JoinHandle<T>,
    #[cfg(target_arch = "wasm32")]
    rx: tokio::sync::oneshot::Receiver<T>,
    #[cfg(target_arch = "wasm32")]
    abort: futures_util::future::AbortHandle,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn spawn<T, F>(f: F) -> Task<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    Task {
        handle: tokio::spawn(f),
    }
}

/// reqwest's wasm futures are not `Send`, so they run on the page's event loop.
#[cfg(target_arch = "wasm32")]
pub(crate) fn spawn<T, F>(f: F) -> Task<T>
where
    T: 'static,
    F: Future<Output = T> + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (f, abort) = futures_util::future::abortable(f);
    wasm_bindgen_futures::spawn_local(async move {
        if let Ok(v) = f.await {
            let _ = tx.send(v);
        }
    });
    Task { rx, abort }
}

impl<T> Task<T> {
    pub(crate) async fn join(&mut self) -> Result<T, SdkError> {
        #[cfg(not(target_arch = "wasm32"))]
        let r = (&mut self.handle)
            .await
            .map_err(|e| SdkError::Task(e.to_string()));
        #[cfg(target_arch = "wasm32")]
        let r = (&mut self.rx)
            .await
            .map_err(|_| SdkError::Task("fetch task ended without a result".into()));
        r
    }

    /// The result if the task has finished, without waiting.
    pub(crate) fn try_join(&mut self) -> Option<Result<T, SdkError>> {
        use futures_util::FutureExt;
        self.join().now_or_never()
    }
}

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.handle.abort();
        #[cfg(target_arch = "wasm32")]
        self.abort.abort();
    }
}

/// Runs a CPU-heavy step under `block_in_place` on a multi-thread runtime, so the runtime's
/// other tasks move to another worker; elsewhere it runs inline.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn cpu<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn cpu<R>(f: impl FnOnce() -> R) -> R {
    f()
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn sleep(d: Duration) {
    tokio::time::sleep(d).await;
}

/// `setTimeout` of the global object, which a page and a Web Worker both have.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn sleep(d: Duration) {
    use wasm_bindgen::{JsCast, JsValue};
    let ms = i32::try_from(d.as_millis()).unwrap_or(i32::MAX);
    let p = js_sys::Promise::new(&mut |resolve, _| {
        let set_timeout = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok());
        if let Some(f) = set_timeout {
            let _ = f.call2(&JsValue::NULL, &resolve, &JsValue::from(ms));
        } else {
            let _ = resolve.call0(&JsValue::NULL);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(p).await;
}
