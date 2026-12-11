//! Thread-local zero-lock Linux kernel pipe pool for on-demand `splice(2)` leasing.
//!
//! INVARIANT:
//! Only completely empty (`buffered == 0`) pipes are ever returned to the pool.
//! If a connection aborts with unread bytes still sitting inside a pipe, `discard()`
//! closes both FDs immediately so zero bytes can EVER leak between connections.

use crate::metrics::Metrics;
use crate::sys;

#[derive(Debug, Clone, Copy)]
pub struct Pipe {
    pub rd: i32,
    pub wr: i32,
}

impl Pipe {
    #[inline]
    pub fn close(self) {
        sys::close_fd(self.rd);
        sys::close_fd(self.wr);
    }
}

pub struct PipePool {
    free: Vec<Pipe>,
    max_cached: usize,
    pipe_size: usize,
}

impl PipePool {
    pub fn new(max_cached: usize, pipe_size: usize) -> Self {
        Self {
            free: Vec::with_capacity(max_cached),
            max_cached,
            pipe_size,
        }
    }

    #[inline]
    pub fn acquire(&mut self, metrics: &Metrics) -> Result<Pipe, i32> {
        if let Some(p) = self.free.pop() {
            metrics.pipe_pool_hits.inc(1);
            return Ok(p);
        }
        metrics.pipe_pool_misses.inc(1);
        let (rd, wr) = sys::create_pipe(self.pipe_size)?;
        Ok(Pipe { rd, wr })
    }

    /// Return a GUARANTEED EMPTY pipe back to the pool (or close if pool is full).
    #[inline]
    pub fn release_clean(&mut self, pipe: Pipe) {
        if self.free.len() < self.max_cached {
            self.free.push(pipe);
        } else {
            pipe.close();
        }
    }

    /// Close a pipe that may still contain unread bytes (NEVER reuse dirty pipes!).
    #[inline]
    pub fn discard_dirty(&mut self, pipe: Pipe, metrics: &Metrics) {
        metrics.pipe_pool_discards.inc(1);
        pipe.close();
    }
}

impl Drop for PipePool {
    fn drop(&mut self) {
        for p in self.free.drain(..) {
            p.close();
        }
    }
}
