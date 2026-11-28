/* SPDX-FileCopyrightText: (c) 2019-2026 Nadim Kobeissi <nadim@symbolic.software>
 * SPDX-License-Identifier: GPL-3.0-only */

#[cfg_attr(not(feature = "lsp"), allow(dead_code))]
pub(crate) const ANALYSIS_STACK: usize = 256 << 20;

#[cfg(feature = "cli")]
pub fn on_analysis_stack<R: Send>(run: impl FnOnce() -> R + Send) -> R {
	let run = std::sync::Mutex::new(Some(run));
	let once = || {
		let held = run.lock().ok().and_then(|mut held| held.take());
		held.map(|run| run())
	};
	let ran = std::thread::scope(|scope| {
		let spawned = std::thread::Builder::new()
			.stack_size(ANALYSIS_STACK)
			.spawn_scoped(scope, once);
		match spawned.map(|handle| handle.join()) {
			Ok(Ok(ran)) => ran,
			Ok(Err(panic)) => std::panic::resume_unwind(panic),
			Err(_) => once(),
		}
	});
	ran.expect("the work is run exactly once")
}

#[cfg(feature = "cli")]
mod pool {
	use std::sync::LazyLock;

	pub(super) static POOL: LazyLock<Option<rayon::ThreadPool>> =
		LazyLock::new(|| build(configured_threads()).ok());

	fn configured_threads() -> usize {
		std::env::var("VERIFPAL_THREADS")
			.ok()
			.and_then(|threads| threads.parse::<usize>().ok())
			.filter(|&threads| threads >= 1)
			.unwrap_or_else(|| {
				std::thread::available_parallelism()
					.map(|threads| threads.get())
					.unwrap_or(1)
			})
	}

	pub(super) fn build(threads: usize) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
		rayon::ThreadPoolBuilder::new()
			.num_threads(threads)
			.thread_name(|index| format!("verifpal-worker-{index}"))
			.stack_size(super::ANALYSIS_STACK)
			.start_handler(|_| crate::console::set_verbosity(crate::console::Verbosity::Silent))
			.build()
	}
}

#[cfg(feature = "cli")]
fn threads() -> usize {
	if rayon::current_thread_index().is_some() {
		rayon::current_num_threads()
	} else {
		pool::POOL
			.as_ref()
			.map_or(1, rayon::ThreadPool::current_num_threads)
	}
}

#[cfg(feature = "cli")]
pub(crate) fn map_ordered<T: Send, R: Send>(
	items: Vec<T>,
	f: impl Fn(T) -> R + Sync + Send,
) -> Vec<R> {
	use rayon::prelude::*;
	if items.len() < 2 || threads() == 1 {
		return items.into_iter().map(f).collect();
	}
	let generation = crate::util::generation::current_generation();
	let run = |item: T| {
		crate::util::generation::enter_generation(generation);
		f(item)
	};
	if rayon::current_thread_index().is_some() {
		return items.into_par_iter().map(run).collect();
	}
	match pool::POOL.as_ref() {
		Some(pool) if crate::util::generation::live_generations() <= 1 => {
			pool.install(|| items.into_par_iter().map(run).collect())
		}
		_ => items.into_iter().map(f).collect(),
	}
}

#[cfg(all(feature = "cli", test))]
pub(crate) fn with_threads<R: Send>(threads: usize, f: impl FnOnce() -> R + Send) -> R {
	let generation = crate::util::generation::current_generation();
	pool::build(threads.max(1))
		.expect("a test thread pool builds")
		.install(move || {
			crate::util::generation::enter_generation(generation);
			f()
		})
}

#[cfg(not(feature = "cli"))]
pub(crate) fn map_ordered<T, R>(items: Vec<T>, f: impl Fn(T) -> R) -> Vec<R> {
	items.into_iter().map(f).collect()
}

#[cfg(all(not(feature = "cli"), test))]
pub(crate) fn with_threads<R>(_threads: usize, f: impl FnOnce() -> R) -> R {
	f()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn map_ordered_preserves_order_and_length() {
		let items: Vec<usize> = (0..10_000).collect();
		let out = map_ordered(items.clone(), |i| i * 2);
		assert_eq!(out.len(), items.len());
		assert!(out.iter().enumerate().all(|(i, &v)| v == i * 2));
	}

	#[test]
	fn map_ordered_is_the_same_under_one_thread_and_many() {
		let items: Vec<u64> = (0..5_000).collect();
		let one = with_threads(1, || {
			map_ordered(items.clone(), |i| i.wrapping_mul(0x9E37_79B9))
		});
		let many = with_threads(4, || {
			map_ordered(items.clone(), |i| i.wrapping_mul(0x9E37_79B9))
		});
		assert_eq!(one, many);
	}

	#[test]
	fn workers_are_silent() {
		let seen = with_threads(4, || {
			map_ordered(vec![(); 64], |()| crate::console::verbosity())
		});
		assert!(
			seen.iter()
				.all(|level| *level == crate::console::Verbosity::Silent)
		);
	}

	#[test]
	fn workers_run_under_the_callers_analysis_generation() {
		let generation = crate::util::generation::next_generation();
		crate::util::generation::enter_generation(generation);
		let seen = with_threads(4, || {
			map_ordered(vec![(); 64], |()| {
				crate::util::generation::current_generation()
			})
		});
		assert!(seen.iter().all(|g| *g == generation));
	}

	#[cfg(feature = "cli")]
	#[test]
	fn an_analysis_recurses_deeper_than_a_default_stack_allows() {
		fn descend(levels: usize) -> usize {
			let frame = [levels as u8; 256];
			match levels {
				0 => usize::from(std::hint::black_box(frame)[0]),
				_ => 1 + descend(std::hint::black_box(levels - 1)),
			}
		}
		assert_eq!(on_analysis_stack(|| descend(100_000)), 100_000);
		let workers = with_threads(2, || map_ordered(vec![(); 4], |()| descend(100_000)));
		assert_eq!(workers, [100_000; 4]);
	}

	#[cfg(feature = "cli")]
	#[test]
	fn a_single_thread_setting_disables_the_pool() {
		assert_eq!(with_threads(1, threads), 1);
	}

	#[cfg(feature = "cli")]
	#[test]
	fn an_analysis_is_identical_under_one_thread_and_many() {
		for model in ["examples/test/exa.vp", "examples/transport-layer/piknik.vp"] {
			let one = with_threads(1, || crate::verify::verify_report(model, 2)).expect("analyses");
			let many =
				with_threads(4, || crate::verify::verify_report(model, 2)).expect("analyses");
			assert_eq!(one.code, many.code, "{model}");
			assert_eq!(one.results.len(), many.results.len(), "{model}");
			for (a, b) in one.results.iter().zip(many.results.iter()) {
				assert_eq!(a.resolved, b.resolved, "{model}");
				assert_eq!(a.subtype, b.subtype, "{model}");
				assert_eq!(a.summary, b.summary, "{model}");
				assert_eq!(a.conclusion, b.conclusion, "{model}");
				assert_eq!(a.trace, b.trace, "{model}");
			}
		}
	}

	#[test]
	fn everything_a_worker_borrows_is_sync() {
		fn assert_sync<T: Sync>() {}
		assert_sync::<crate::verify::context::VerifyContext>();
		assert_sync::<crate::protocol::ProtocolTrace>();
		assert_sync::<crate::theory::AttackerState>();
		assert_sync::<crate::solve::symbolic::SymbolicState>();
		assert_sync::<crate::term::Value>();
		assert_sync::<crate::solve::control::TermBound>();
	}
}
