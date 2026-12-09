//! Running blocking work off the interface thread.
use iced::futures::channel::{mpsc, oneshot};
use iced::futures::{Future, Stream};
use std::sync::atomic::{AtomicBool, Ordering};

static BROKE_OFF: AtomicBool = AtomicBool::new(false);

/// A background job stopped partway through, so whatever waits for it never hears back.
pub fn broke_off() -> bool {
    BROKE_OFF.load(Ordering::Relaxed)
}

fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    if outcome.is_err() {
        BROKE_OFF.store(true, Ordering::Relaxed);
    }
    outcome.ok()
}

pub fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> impl Future<Output = T> + Send + 'static {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        if let Some(value) = guarded(f) {
            let _ = tx.send(value);
        }
    });
    // A job that broke off has no answer to give: the page keeps waiting
    // rather than panicking inside the executor.
    async move {
        match rx.await {
            Ok(value) => value,
            Err(_) => std::future::pending().await,
        }
    }
}

pub fn blocking_stream<T: Send + 'static>(
    f: impl FnOnce(&dyn Fn(T)) + Send + 'static,
) -> impl Stream<Item = T> + Send + 'static {
    let (tx, rx) = mpsc::unbounded();
    std::thread::spawn(move || {
        let emit = move |item: T| {
            let _ = tx.unbounded_send(item);
        };
        guarded(|| f(&emit));
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::futures::StreamExt;

    #[test]
    fn a_job_that_breaks_off_is_noticed_and_ends_its_stream() {
        let items: Vec<u8> = iced::futures::executor::block_on(
            blocking_stream(|emit| {
                emit(1);
                panic!("broke off on purpose");
            })
            .collect(),
        );
        assert_eq!(items, [1]);
        assert!(broke_off());
    }
}
