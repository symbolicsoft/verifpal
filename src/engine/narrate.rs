/* SPDX-FileCopyrightText: (c) 2019-2026 Nadim Kobeissi <nadim@symbolic.software>
 * SPDX-License-Identifier: GPL-3.0-only */

use std::sync::Arc;

use super::exec::{Context, Execution, Taken};
use super::judgment::Violation;
use super::knowledge::{Knowledge, Origin};
use super::program::{DeliveryIdx, Event, RunIdx};
use super::unlink::Link;
use crate::primitive::Capability;
use crate::protocol::{ProtocolTrace, SlotIdx};
use crate::syntax::names::{ATTACKER_NAME, copy_base_name};
use crate::syntax::{PrincipalId, Query, Span};
use crate::term::{Constant, Primitive, Value, ValueId};
use crate::theory::{DerivationRecord, masked};
use crate::util::IdMap;
use crate::verify::StepKind;
use crate::verify::{Prose, Subtype, TraceStep, TraceValue, prose};

pub(crate) struct Narrator<'a, 'b> {
	cx: &'a Context<'b>,
	ex: &'a Execution,
	honest: &'a Execution,
	names: Names,
	unshaped: Names,
	honest_names: Names,
	cutoff: usize,
	within: Option<Knowledge>,
	gated: Vec<(RunIdx, SlotIdx)>,
	pub(crate) steps: Vec<TraceStep>,
	explained: crate::term::hashing::TermSet,
	forged: crate::term::hashing::TermSet,
	rebuilt: crate::term::hashing::TermSet,
	pending: Vec<Value>,
}

struct Names {
	entries: IdMap<u64, Vec<(Value, String)>>,
	shaped: Vec<String>,
}

fn excluded(exclude: &[&str], name: &str) -> bool {
	let base = copy_base_name(name);
	exclude
		.iter()
		.any(|e| *e == name || copy_base_name(e) == base)
}

impl Names {
	fn of(cx: &Context, ex: &Execution, honest: &Execution) -> Names {
		let attacker_key = crate::primitive::attacker_public_key();
		let mut names = Names {
			entries: IdMap::default(),
			shaped: Vec::new(),
		};
		for (r, run) in ex.runs.iter_enumerated() {
			for (slot, held) in run.env.iter_enumerated() {
				let Some(h) = held else {
					continue;
				};
				let constant = &cx.km.slots[slot].constant;
				if h.authored || crate::syntax::names::is_anonymous_name(&constant.name) {
					continue;
				}
				let name = constant.to_string();
				let unchanged = honest.runs[r]
					.held(slot)
					.is_some_and(|o| o.value.equivalent(&h.value, true));
				if !unchanged && !names.shaped.contains(&name) {
					names.shaped.push(name.clone());
				}
				for form in [&h.value, &h.pre] {
					if matches!(form, Value::Constant(_)) || form.equivalent(&attacker_key, true) {
						continue;
					}
					let bucket = names.entries.entry(form.hash_value()).or_default();
					if bucket
						.iter()
						.any(|(v, n)| *n == name && v.equivalent(form, true))
					{
						continue;
					}
					bucket.push((form.clone(), name.clone()));
				}
			}
		}
		names
	}

	fn shaped(&self, name: &str) -> bool {
		self.shaped.iter().any(|s| s == name)
	}

	fn unshaped(&self) -> Names {
		let entries = self
			.entries
			.iter()
			.map(|(hash, bucket)| {
				let kept = bucket
					.iter()
					.filter(|(_, name)| !self.shaped(name))
					.cloned()
					.collect();
				(*hash, kept)
			})
			.collect();
		Names {
			entries,
			shaped: Vec::new(),
		}
	}

	fn lookup(&self, v: &Value, exclude: &[&str]) -> Option<&str> {
		self.entries
			.get(&v.hash_value())?
			.iter()
			.filter(|(known, name)| !excluded(exclude, name) && known.equivalent(v, true))
			.map(|(_, name)| name.as_str())
			.min_by_key(|name| (self.shaped(name), copy_base_name(name) != *name))
	}
}

fn attacker() -> Prose {
	Prose::principal(ATTACKER_NAME)
}

fn head(p: &Primitive) -> String {
	match crate::primitive::threshold(p.id) {
		Some(_) => format!("{}[{}]", crate::primitive::name(p.id), p.threshold),
		None => crate::primitive::name(p.id).to_string(),
	}
}

impl<'a, 'b> Narrator<'a, 'b> {
	pub(crate) fn new(cx: &'a Context<'b>, ex: &'a Execution, honest: &'a Execution) -> Self {
		let names = Names::of(cx, ex, honest);
		Narrator {
			cx,
			ex,
			honest,
			unshaped: names.unshaped(),
			names,
			honest_names: Names::of(cx, honest, honest),
			cutoff: ex.order.len(),
			within: None,
			gated: Vec::new(),
			steps: Vec::new(),
			explained: crate::term::hashing::TermSet::default(),
			forged: crate::term::hashing::TermSet::default(),
			rebuilt: crate::term::hashing::TermSet::default(),
			pending: Vec::new(),
		}
	}

	pub(crate) fn continued(mut self, whole: &'a Execution) -> Self {
		let program = self.cx.program;
		let from = self.ex.order.len();
		let acts = whole.order.iter().skip(from).any(|taken| {
			match program.runs[taken.run].steps[taken.step].event {
				Event::Recv(d) => program.deliveries[d].slots.iter().any(|&(slot, _)| {
					whole.runs[taken.run]
						.held(slot)
						.is_none_or(|held| held.installed.is_some())
				}),
				_ => false,
			}
		});
		if !acts {
			return self;
		}
		let mut later = Narrator::new(self.cx, whole, self.honest);
		later.steps = std::mem::take(&mut self.steps);
		later.explained = std::mem::take(&mut self.explained);
		later.forged = std::mem::take(&mut self.forged);
		later.gated = std::mem::take(&mut self.gated);
		later.actions(from);
		later
	}

	fn prefix(&self) -> usize {
		self.ex
			.order
			.get(self.cutoff)
			.map_or(self.ex.knowledge.len(), |taken| taken.known)
	}

	fn phase(&self) -> i32 {
		match (&self.within, self.ex.order.get(self.cutoff)) {
			(Some(world), _) => world.state.current_phase,
			(None, Some(taken)) => taken.phase,
			(None, None) => self.ex.knowledge.state.current_phase,
		}
	}

	fn view(&self) -> (&Knowledge, usize) {
		match &self.within {
			Some(world) => (world, world.len()),
			None => (&self.ex.knowledge, self.prefix()),
		}
	}

	fn disclosure(&self, v: &Value) -> Option<Origin> {
		self.disclosed_in(&self.ex.order[..self.cutoff], v, |_, _| true)
	}

	fn beside(&self, v: &Value) -> Option<Origin> {
		let program = self.cx.program;
		let taken = self.ex.order.get(self.cutoff)?;
		let Event::Recv(d) = program.runs[taken.run].steps[taken.step].event else {
			return None;
		};
		if self.within.is_some()
			|| !crate::term::subterms(v).any(|term| self.ex.knowledge.proven(term))
		{
			return None;
		}
		let later = &self.ex.order[self.cutoff..];
		let ends = later
			.iter()
			.position(|step| step.phase != taken.phase)
			.unwrap_or(later.len());
		let receive = &program.deliveries[d].slots;
		self.disclosed_in(&later[..ends], v, |run, slot| {
			let discloser = &self.ex.runs[run];
			discloser
				.held(slot)
				.is_some_and(|held| !held.authored && held.fed.is_empty())
				&& !receive
					.iter()
					.any(|&(at, _)| discloser.past.contains(&(taken.run, at)))
		})
	}

	fn disclosed_in(
		&self,
		steps: &[Taken],
		v: &Value,
		counts: impl Fn(RunIdx, SlotIdx) -> bool,
	) -> Option<Origin> {
		let program = self.cx.program;
		steps.iter().find_map(|&Taken { run, step, .. }| {
			match program.runs[run].steps[step].event {
				Event::Leak(slot) => (self.ex.runs[run]
					.held(slot)
					.is_some_and(|h| h.value.equivalent(v, true))
					&& counts(run, slot))
				.then_some(Origin::Leak { run, slot }),
				Event::Send(d) => {
					let sent = self.ex.sent[d].as_ref()?;
					program.deliveries[d]
						.slots
						.iter()
						.zip(sent)
						.find(|&(&(slot, _), value)| value.equivalent(v, true) && counts(run, slot))
						.map(|(&(slot, _), _)| Origin::Wire { run, slot })
				}
				_ => None,
			}
		})
	}

	fn available(&self, v: &Value) -> bool {
		let (knowledge, len) = self.view();
		if knowledge.knows(v).is_some_and(|i| i < len) {
			return true;
		}
		match v {
			Value::Primitive(p) => self.oriented(p).is_some(),
			Value::Constant(_) | Value::Variable(_) => false,
		}
	}

	fn oriented(&self, p: &Arc<Primitive>) -> Option<Arc<Primitive>> {
		if p.arguments.iter().all(|a| self.available(a)) {
			return Some(Arc::clone(p));
		}
		let swapped = crate::primitive::commutativity_swap(p)?;
		swapped
			.arguments
			.iter()
			.all(|a| self.available(a))
			.then(|| Arc::new(swapped))
	}

	fn render(&self, names: &Names, p: &Arc<Primitive>, exclude: &[&str]) -> String {
		let oriented = self.oriented(p).unwrap_or_else(|| Arc::clone(p));
		let args: Vec<String> = oriented
			.arguments
			.iter()
			.map(|a| self.named(names, a, exclude))
			.collect();
		let projection = if crate::primitive::has_single_output(oriented.id) {
			String::new()
		} else {
			format!("|{}", oriented.output + 1)
		};
		format!(
			"{}({}){}{}",
			head(&oriented),
			args.join(", "),
			projection,
			if oriented.instance_check { "?" } else { "" }
		)
	}

	fn spell(&self, names: &Names, v: &Value, exclude: &[&str]) -> String {
		match v {
			Value::Constant(_) | Value::Variable(_) => v.to_string(),
			Value::Primitive(p) => self.render(names, p, exclude),
		}
	}

	fn named(&self, names: &Names, v: &Value, exclude: &[&str]) -> String {
		match names.lookup(v, exclude) {
			Some(name) => name.to_string(),
			None => self.spell(names, v, exclude),
		}
	}

	pub(crate) fn term(&self, v: &Value, exclude: &[&str]) -> Prose {
		Prose::term(self.named(&self.names, v, exclude))
	}

	pub(crate) fn spelled(&self, v: &Value, exclude: &[&str]) -> Prose {
		Prose::term(self.spell(&self.names, v, exclude))
	}

	fn delivered(&self, v: &Value, exclude: &[&str]) -> String {
		match self.names.lookup(v, exclude) {
			Some(name) if !self.names.shaped(name) => name.to_string(),
			_ => self.spell(&self.names, v, exclude),
		}
	}

	fn subject(&self, v: &Value) -> Prose {
		match self.names.lookup(v, &[]) {
			Some(name) if self.names.shaped(name) => {
				prose!(
					"{}, where it is {}",
					Prose::term(name),
					self.spelled(v, &[name])
				)
			}
			Some(name) => Prose::term(name),
			None => self.spelled(v, &[]),
		}
	}

	fn list(&self, values: &[Value]) -> Prose {
		Prose::join(
			&values.iter().map(|v| self.term(v, &[])).collect::<Vec<_>>(),
			", ",
		)
	}

	pub(crate) fn declared(&self, slot: SlotIdx) -> Prose {
		Prose::term(&self.cx.km.slots[slot].initial_value)
	}

	fn say(&mut self, line: Prose) {
		self.steps.push(TraceStep::new(StepKind::Derive, line));
	}

	fn say_routed(
		&mut self,
		(sender, recipient): (RunIdx, RunIdx),
		kind: StepKind,
		text: Prose,
		values: Vec<TraceValue>,
	) {
		let runs = &self.cx.program.runs;
		let mut step = TraceStep::new(kind, text);
		step.sender = Some(runs[sender].name.clone());
		step.recipient = Some(runs[recipient].name.clone());
		step.values = values;
		self.steps.push(step);
	}

	pub(crate) fn explain(&mut self, v: &Value, at: usize) {
		let outer = std::mem::replace(&mut self.cutoff, at);
		self.visit(v, false);
		self.cutoff = outer;
	}

	fn visit(&mut self, v: &Value, opened: bool) {
		match self
			.pending
			.iter()
			.filter(|p| p.equivalent(v, true))
			.count()
		{
			0 => {}
			1 => {
				self.pending.push(v.clone());
				self.build(v);
				self.pending.pop();
				return;
			}
			_ => return,
		}
		let reopened = opened && self.forged.contains(v);
		if self.explained.insert(v.clone()) || reopened {
			self.pending.push(v.clone());
			self.narrate(v, opened);
			self.pending.pop();
		}
	}

	fn proving(&self, knowledge: &Knowledge, len: usize, v: &Value) -> Option<Knowledge> {
		let nested = self.within.is_some();
		knowledge.proving(v, self.phase(), |at, known| {
			at < len
				&& (nested
					|| !matches!(knowledge.origin(at), Origin::Derived(_))
					|| self.disclosure(known).is_some())
		})
	}

	fn build(&mut self, v: &Value) {
		if let Value::Primitive(p) = v
			&& let Some(built) = self.oriented(p)
		{
			for argument in &built.arguments {
				self.visit(argument, false);
			}
			self.constructs(v);
			return;
		}
		let (knowledge, len) = self.view();
		let capabilities = knowledge.capabilities().clone();
		let keep: Vec<bool> = (0..knowledge.len()).map(|k| k < len).collect();
		let mut restricted = knowledge.state.retaining(&keep).into_owned();
		let phase = self.phase();
		if phase != restricted.current_phase {
			restricted.current_phase = phase;
			restricted.chain = crate::theory::attacker::next_chain();
		}
		if let Value::Primitive(p) = v
			&& let Some(built) =
				crate::theory::can_reconstruct_primitive(p, &capabilities, &restricted)
		{
			for ingredient in built.supplied() {
				self.visit(ingredient, false);
			}
			for ingredient in built.held() {
				self.visit(ingredient, true);
			}
			self.derives(&built, v);
			return;
		}
		let mut inputs = crate::theory::KnowledgeInputs::new(&capabilities, &restricted);
		for idx in inputs.of_value(v).unwrap_or_default() {
			let ingredient = restricted.known[idx.get()].clone();
			self.visit(&ingredient, false);
		}
		if matches!(v, Value::Primitive(_)) {
			self.constructs(v);
		}
	}

	fn narrate(&mut self, v: &Value, opened: bool) {
		if !opened && self.view().0.proven(v) {
			self.forged.insert(v.clone());
		}
		let (knowledge, len) = self.view();
		let held = knowledge.knows(v).filter(|&i| i < len);
		if held.is_some()
			&& knowledge.proven(v)
			&& opened
			&& let Some(world) = self.proving(knowledge, len, v)
		{
			let outer = self.within.replace(world);
			self.narrate(v, opened);
			self.within = outer;
			return;
		}
		let origin = match held.map(|i| knowledge.origin(i).clone()) {
			Some(Origin::Derived(first)) => self
				.disclosure(v)
				.or_else(|| self.beside(v))
				.unwrap_or(Origin::Derived(first)),
			Some(origin) => origin,
			None => match self.beside(v) {
				Some(origin) => origin,
				None => {
					self.build(v);
					return;
				}
			},
		};
		match origin {
			Origin::Initial => {}
			Origin::Wire { run, slot } => {
				let name = self.cx.km.slots[slot].constant.to_string();
				let honest = self.honest.runs[run].held(slot).map(|h| &h.value);
				if honest.is_some_and(|h| h.equivalent(v, true)) {
					self.say(prose!(
						"{} observes {} on the wire.",
						attacker(),
						Prose::term(&name)
					));
				} else {
					let shown = self.term(v, &[&name]);
					self.say(prose!(
						"{} observes {} on the wire, where it is {}.",
						attacker(),
						Prose::term(&name),
						shown
					));
				}
			}
			Origin::Leak { run, slot } => {
				let name = self.cx.km.slots[slot].constant.to_string();
				let leaker = &self.cx.program.runs[run].name;
				let mut step = TraceStep::new(
					StepKind::Derive,
					prose!(
						"{} is handed {} by a leaks declaration in {}.",
						attacker(),
						Prose::term(&name),
						Prose::principal(leaker)
					),
				);
				step.principal = Some(leaker.clone());
				step.values = vec![TraceValue {
					name,
					installed: None,
					was: None,
					guarded: false,
				}];
				self.steps.push(step);
			}
			Origin::Derived(record) => {
				for ingredient in record.held() {
					self.visit(ingredient, true);
				}
				for ingredient in record.supplied() {
					self.visit(ingredient, false);
				}
				self.derives(&record, v);
			}
		}
	}

	fn constructs(&mut self, v: &Value) {
		let shown = self.subject(v);
		self.say(prose!("{} constructs {}.", attacker(), shown));
	}

	fn derives(&mut self, record: &DerivationRecord, v: &Value) {
		let line = match record {
			DerivationRecord::Decomposed { of, using } => prose!(
				"{} opens {} with {}, obtaining {}.",
				attacker(),
				self.term(of, &[]),
				self.list(using),
				self.term(v, &[])
			),
			DerivationRecord::Reconstructed { .. } => return self.constructs(v),
			DerivationRecord::Combined { from } => prose!(
				"{} combines {} out of the partial signatures {}.",
				attacker(),
				self.subject(v),
				self.list(from)
			),
			DerivationRecord::Recomposed { using, .. } => prose!(
				"{} interpolates {} from {}.",
				attacker(),
				self.term(v, &[]),
				self.list(using)
			),
			DerivationRecord::Fragment { of } => prose!(
				"{} splits {} and takes {}.",
				attacker(),
				self.term(of, &[]),
				self.term(v, &[])
			),
			DerivationRecord::Rewritten { of, using, .. } => {
				let name = match of {
					Value::Primitive(p) => Prose::primitive(crate::primitive::name(p.id)),
					Value::Constant(_) | Value::Variable(_) => Prose::from("a rewrite"),
				};
				prose!(
					"{} applies {} to {}, obtaining {}.",
					attacker(),
					name,
					self.list(using),
					self.subject(v)
				)
			}
			DerivationRecord::Broken { of, capability, .. } => match capability {
				Capability::Weak => prose!(
					"{} breaks {} under the declared `{}` assumption, obtaining {}.",
					attacker(),
					self.term(of, &[]),
					capability.name(),
					self.term(v, &[])
				),
				Capability::Malleable => prose!(
					"Under the declared `{}` assumption, {} reshapes {} into {}.",
					capability.name(),
					attacker(),
					self.term(of, &[]),
					self.subject(v)
				),
				_ => prose!(
					"Under the declared `{}` assumption, {} forges {}.",
					capability.name(),
					attacker(),
					self.subject(v)
				),
			},
			DerivationRecord::Reused { of, with, using } if using.is_empty() => prose!(
				"{} recovers {} from {}: {} shares its {}.",
				attacker(),
				self.term(v, &[]),
				self.term(of, &[]),
				self.term(with, &[]),
				crate::primitive::reuse_fixed_names(of)
			),
			DerivationRecord::Reused { of, with, using } => prose!(
				"{} recovers {} from {}: {} shares its {}, and {} knows {}.",
				attacker(),
				self.term(v, &[]),
				self.term(of, &[]),
				self.term(with, &[]),
				crate::primitive::reuse_fixed_names(of),
				attacker(),
				if whole(with, &using[0]) {
					format!("its {}", crate::primitive::reuse_masked_name(with))
				} else {
					format!(
						"the matching field of its {}",
						crate::primitive::reuse_masked_name(with)
					)
				}
			),
			DerivationRecord::ReusedForge { with, using } => prose!(
				"{} forges {} under the {} shared by {} and {}, knowing {}.",
				attacker(),
				self.subject(v),
				crate::primitive::reuse_fixed_names(&with[0]),
				self.term(&with[0], &[]),
				self.term(&with[1], &[]),
				if using
					.first()
					.is_some_and(|known| with.iter().any(|m| whole(m, known)))
				{
					format!(
						"the {} of one of them",
						crate::primitive::reuse_masked_name(&with[0])
					)
				} else {
					format!(
						"the {} beneath every field it writes",
						crate::primitive::reuse_masked_name(&with[0])
					)
				}
			),
			DerivationRecord::Retagged { of, with, .. } if whole(of, masked(v).unwrap_or(v)) => {
				prose!(
					"{} re-tags {} as {}: {} shares its {}.",
					attacker(),
					self.term(of, &[]),
					self.subject(v),
					self.term(with, &[]),
					crate::primitive::reuse_fixed_names(of)
				)
			}
			DerivationRecord::Retagged { of, with, .. } => prose!(
				"{} rewrites {} as {}: {} shares its {}, so {} can splice their {} fields, overwrite those it knows and re-tag the result.",
				attacker(),
				self.term(of, &[]),
				self.subject(v),
				self.term(with, &[]),
				crate::primitive::reuse_fixed_names(of),
				attacker(),
				crate::primitive::reuse_masked_name(of)
			),
			DerivationRecord::Initial | DerivationRecord::Leaked | DerivationRecord::Obtained => {
				return;
			}
		};
		self.say(line);
	}

	fn received_at(&self, run: RunIdx, slot: SlotIdx) -> usize {
		let program = self.cx.program;
		program.runs[run]
			.step_of_slot
			.get(&slot)
			.and_then(|&step| {
				self.ex
					.order
					.iter()
					.position(|taken| taken.run == run && taken.step == step)
			})
			.unwrap_or(self.ex.order.len())
	}

	fn sent_before(&self, d: DeliveryIdx, at: usize) -> bool {
		let program = self.cx.program;
		let sender = program.deliveries[d].sender;
		self.ex.order[..at.min(self.ex.order.len())]
			.iter()
			.any(|taken| {
				taken.run == sender
					&& program.runs[taken.run].steps[taken.step].event == Event::Send(d)
			})
	}

	pub(crate) fn replayed_from(
		&self,
		run: RunIdx,
		slot: SlotIdx,
		value: &Value,
	) -> Option<&'static str> {
		let at = self.received_at(run, slot);
		let program = self.cx.program;
		let km = self.cx.km;
		let id = km.slots[slot].constant.id;
		let within = |groups: &IdMap<ValueId, Arc<Vec<ValueId>>>, s: SlotIdx| {
			groups
				.get(&id)
				.is_some_and(|group| group.contains(&km.slots[s].constant.id))
		};
		let sender = program
			.deliveries
			.iter()
			.find(|delivery| {
				delivery.recipient == run && delivery.slots.iter().any(|&(s, _)| s == slot)
			})
			.map(|delivery| delivery.sender);
		let copy_of_sender = |other: RunIdx, to: RunIdx| {
			sender.is_some_and(|sender| {
				other != sender
					&& km.interchangeable_for(
						program.runs[other].id,
						program.runs[sender].id,
						slot,
						Some(program.runs[to].id),
					)
			})
		};
		program
			.sends(&self.ex.sent)
			.filter(|&(d, delivery, _, v)| {
				delivery.recipient != run && self.sent_before(d, at) && v.equivalent(value, true)
			})
			.find_map(|(_, delivery, s, _)| {
				if s == slot {
					copy_of_sender(delivery.sender, delivery.recipient).then_some("run")
				} else if within(&km.session_siblings, s) {
					Some("session")
				} else if within(&km.copy_siblings, s) {
					Some("scenario")
				} else {
					None
				}
			})
	}

	pub(crate) fn installs(&mut self) {
		let program = self.cx.program;
		for (run, state) in self.ex.runs.iter_enumerated() {
			if state.idle {
				let mut step = TraceStep::new(
					StepKind::Idle,
					prose!(
						"{} never starts a session in this execution.",
						Prose::principal(&program.runs[run].name)
					),
				);
				step.principal = Some(program.runs[run].name.clone());
				self.steps.push(step);
			}
		}
		self.actions(0);
	}

	fn actions(&mut self, from: usize) {
		let program = self.cx.program;
		for (at, &Taken { run, step, .. }) in self.ex.order.iter().enumerate().skip(from) {
			match program.runs[run].steps[step].event {
				Event::Recv(d) => self.delivery(at, run, d),
				Event::Assign(slot) if self.influenced(run, slot, &mut Vec::new()) => {
					self.gate(run, slot);
				}
				_ => {}
			}
		}
	}

	fn constructed(&self, v: &Value) -> bool {
		let (knowledge, len) = self.view();
		knowledge.knows(v).is_some_and(|i| {
			i < len
				&& self.disclosure(v).is_none()
				&& matches!(
					knowledge.origin(i),
					Origin::Derived(DerivationRecord::Reconstructed { .. })
				)
		})
	}

	fn opened_out_of(&self, outer: &Value, inner: &Value) -> bool {
		let (knowledge, len) = self.view();
		knowledge.knows(inner).is_some_and(|i| {
			i < len
				&& self.disclosure(inner).is_none()
				&& match knowledge.origin(i) {
					Origin::Derived(
						DerivationRecord::Decomposed { of, .. }
						| DerivationRecord::Fragment { of }
						| DerivationRecord::Broken {
							of,
							capability: Capability::Weak,
							..
						}
						| DerivationRecord::Reused { of, .. },
					) => of.equivalent(outer, true),
					_ => false,
				}
		})
	}

	fn opens(&mut self, outer: &Value, inner: &Value) -> bool {
		let Value::Primitive(p) = outer else {
			return false;
		};
		let (knowledge, _) = self.view();
		let (capabilities, attacker) = (knowledge.capabilities(), &knowledge.state);
		let reveals = |found: &[Value]| found.iter().any(|v| v.equivalent(inner, true));
		let record = match crate::theory::can_decompose(p, capabilities, attacker) {
			Some(opened) if reveals(&opened.revealed) => DerivationRecord::Decomposed {
				of: outer.clone(),
				using: opened.used,
			},
			_ if crate::theory::can_break_weak(p, capabilities, attacker)
				.is_some_and(|broken| reveals(&broken)) =>
			{
				DerivationRecord::Broken {
					of: outer.clone(),
					capability: Capability::Weak,
					using: Vec::new(),
				}
			}
			_ => return false,
		};
		for key in record.supplied() {
			self.visit(key, false);
		}
		self.derives(&record, inner);
		true
	}

	fn recognizes(&mut self, outer: &Value, inner: &Value) {
		if inner.equivalent(outer, true) || self.constructed(outer) {
			return;
		}
		let built = match outer {
			Value::Primitive(p) if !self.opened_out_of(outer, inner) => self.oriented(p),
			_ => None,
		};
		let Some(built) = built else {
			if self.opened_out_of(outer, inner) || !self.opens(outer, inner) {
				self.visit(inner, false);
			}
			return;
		};
		if !self.rebuilt.insert(outer.clone()) {
			return;
		}
		let mut from: Vec<Prose> = Vec::new();
		for argument in &built.arguments {
			self.visit(argument, false);
			let shown = self.term(argument, &[]);
			if !from.contains(&shown) {
				from.push(shown);
			}
		}
		let shown = self.term(outer, &[]);
		let from = match from.split_last() {
			Some((last, rest)) if !rest.is_empty() => {
				prose!("{} and {}", Prose::join(rest, ", "), last)
			}
			_ => Prose::join(&from, ", "),
		};
		self.say(prose!(
			"{} rebuilds {} from {}, which matches the value it holds.",
			attacker(),
			shown,
			from
		));
	}

	fn confirmed(&mut self, check: &Value) {
		let Value::Primitive(p) = check else {
			return;
		};
		if !self.rebuilt.insert(check.clone()) {
			return;
		}
		for argument in &p.arguments {
			self.visit(argument, false);
		}
		let shown = self.spelled(check, &[]);
		self.say(prose!("{} runs {}, which succeeds.", attacker(), shown));
	}

	fn linked(&mut self, link: &Link, resolved: &[(Constant, Value)]) {
		for (legs, (_, whole)) in link.legs.iter().zip(resolved) {
			self.visit(whole, false);
			for leg in legs {
				match &leg.check {
					Some(check) => self.confirmed(check),
					None => self.recognizes(&leg.from, &leg.to),
				}
			}
		}
		self.visit(&link.value, false);
	}

	fn delivery(&mut self, at: usize, run: RunIdx, d: DeliveryIdx) {
		let program = self.cx.program;
		let delivery = &program.deliveries[d];
		let route = prose!(
			"{} to {}",
			Prose::principal(&program.runs[delivery.sender].name),
			Prose::principal(&program.runs[delivery.recipient].name)
		);
		let dropped: Vec<TraceValue> = delivery
			.slots
			.iter()
			.filter(|&&(slot, _)| self.ex.runs[run].held(slot).is_none())
			.map(|&(slot, guarded)| TraceValue {
				name: self.cx.km.slots[slot].constant.to_string(),
				installed: None,
				was: None,
				guarded,
			})
			.collect();
		if !dropped.is_empty() {
			let recipient = &program.runs[delivery.recipient].name;
			let names: Vec<Prose> = dropped.iter().map(|v| Prose::term(&v.name)).collect();
			let mut step = TraceStep::new(
				StepKind::Drop,
				prose!(
					"{} drops {} ({}), and {} continues without {}.",
					attacker(),
					Prose::join(&names, ", "),
					route,
					Prose::principal(recipient),
					if dropped.len() == 1 { "it" } else { "them" }
				),
			);
			step.sender = Some(program.runs[delivery.sender].name.clone());
			step.recipient = Some(recipient.clone());
			step.principal = Some(recipient.clone());
			step.values = dropped;
			self.steps.push(step);
		}
		let replayed = self.replays(run, d, &route);
		let mut was = Vec::new();
		let mut items = Vec::new();
		for (k, &(slot, _)) in delivery.slots.iter().enumerate() {
			if replayed.contains(&slot) || self.ex.runs[run].held(slot).is_none() {
				continue;
			}
			if let Some(item) = self.replacement(at, run, d, k, slot, &mut was) {
				items.push(item);
			}
		}
		if items.is_empty() {
			return;
		}
		let note = if was.is_empty() {
			Prose::default()
		} else {
			prose!(" ({})", Prose::join(&was, "; "))
		};
		let names: Vec<Prose> = items.iter().map(|item| Prose::term(&item.name)).collect();
		let values: Vec<Prose> = items
			.iter()
			.filter_map(|item| item.installed.as_ref())
			.map(Prose::term)
			.collect();
		let text = prose!(
			"{} replaces {} (sent by {}) with {}.{}",
			attacker(),
			Prose::join(&names, ", "),
			route,
			Prose::join(&values, ", "),
			note
		);
		self.say_routed(
			(delivery.sender, delivery.recipient),
			StepKind::Mutations,
			text,
			items,
		);
	}

	fn replays(&mut self, run: RunIdx, d: DeliveryIdx, route: &Prose) -> Vec<SlotIdx> {
		let km = self.cx.km;
		let delivery = &self.cx.program.deliveries[d];
		let mut replayed = Vec::new();
		for &(slot, _) in &delivery.slots {
			let Some(h) = self.ex.runs[run].held(slot) else {
				continue;
			};
			if h.installed.is_none() {
				continue;
			}
			let Some(axis) = self.replayed_from(run, slot, &h.value) else {
				continue;
			};
			let value = h.value.clone();
			let name = km.slots[slot].constant.to_string();
			let shown = self.spelled(&value, &[&name]);
			self.explained.insert(value.clone());
			replayed.push(slot);
			self.say_routed(
				(delivery.sender, delivery.recipient),
				StepKind::Replay,
				prose!(
					"{} replays {} ({}) from another {}, where it is {}.",
					attacker(),
					Prose::term(&name),
					route,
					axis,
					shown
				),
				vec![TraceValue {
					name,
					installed: Some(shown.to_string()),
					was: None,
					guarded: false,
				}],
			);
		}
		replayed
	}

	fn replacement(
		&mut self,
		at: usize,
		run: RunIdx,
		d: DeliveryIdx,
		k: usize,
		slot: SlotIdx,
		was: &mut Vec<Prose>,
	) -> Option<TraceValue> {
		let program = self.cx.program;
		let km = self.cx.km;
		let h = self.ex.runs[run].held(slot)?;
		h.installed.as_ref()?;
		let value = h.value.clone();
		let constant = km.slots[slot].constant.to_string();
		let own: [&str; 1] = [&constant];
		self.explain(&value, at);
		let previous = self.honest.runs[run].held(slot).map(|honest| &honest.value);
		let displaced = previous.map(|honest| self.spell(&self.honest_names, honest, &own));
		let mut shown = self.delivered(&value, &own);
		if displaced.as_ref() == Some(&shown)
			&& previous.is_some_and(|honest| !honest.equivalent(&value, true))
		{
			shown = self.named(&self.unshaped, &value, &own);
		}
		let shown_was = previous.filter(|honest| {
			!honest.equivalent(&value, true)
				&& honest
					.as_constant()
					.is_none_or(|c| c.name.as_ref() != constant)
		});
		if shown_was.is_some()
			&& let Some(honest) = &displaced
		{
			was.push(prose!(
				"{} was {}",
				Prose::term(&constant),
				Prose::term(honest)
			));
		} else if previous.is_some_and(|honest| honest.equivalent(&value, true)) {
			let sender = Prose::principal(&program.runs[program.deliveries[d].sender].name);
			match self.ex.sent[d].as_ref().and_then(|sent| sent.get(k)) {
				Some(sent) if !sent.equivalent(&value, true) => was.push(prose!(
					"{} sent {} in this execution",
					sender,
					self.spelled(sent, &own)
				)),
				None => {
					let unsent = prose!("{} does not send this message in this execution", sender);
					if !was.contains(&unsent) {
						was.push(unsent);
					}
				}
				Some(_) => {}
			}
		}
		Some(TraceValue {
			name: constant,
			installed: Some(shown),
			was: displaced,
			guarded: false,
		})
	}

	pub(crate) fn public(&mut self, v: &Value) {
		if let Some(i) = self.ex.knowledge.knows(v)
			&& matches!(self.ex.knowledge.origin(i), Origin::Initial)
			&& self.explained.insert(v.clone())
		{
			let shown = self.term(v, &[]);
			self.say(prose!("{} knows {}: it is public.", attacker(), shown));
		}
	}

	pub(crate) fn received(&mut self, run: RunIdx, slot: SlotIdx, sender: RunIdx) {
		let runs = &self.cx.program.runs;
		let name = self.cx.km.slots[slot].constant.to_string();
		let text = prose!(
			"{} received {} from {}.",
			Prose::principal(&runs[run].name),
			Prose::term(&name),
			Prose::principal(&runs[sender].name)
		);
		self.say_routed(
			(sender, run),
			StepKind::Received,
			text,
			vec![TraceValue {
				name,
				installed: None,
				was: None,
				guarded: false,
			}],
		);
	}

	pub(crate) fn built_from(&mut self, slot: SlotIdx, value: &Value) {
		let mut leaves: Vec<Prose> = Vec::new();
		for c in value.constant_leaves() {
			let name = Prose::term(c);
			if !leaves.contains(&name) {
				leaves.push(name);
			}
		}
		if leaves.is_empty() {
			return;
		}
		self.steps.push(TraceStep::new(
			StepKind::Static,
			prose!(
				"No value {} is built from is generated fresh: {}.",
				Prose::term(&self.cx.km.slots[slot].constant),
				Prose::join(&leaves, ", ")
			),
		));
	}

	pub(crate) fn resolves(&mut self, resolved: &[(Constant, Value)]) {
		for (c, v) in resolved {
			let name = c.to_string();
			let shown = self.spelled(v, &[&name]);
			self.steps.push(TraceStep::new(
				StepKind::Resolves,
				prose!("In this state {} resolves to {}.", Prose::term(c), shown),
			));
		}
	}

	fn influenced(&self, run: RunIdx, slot: SlotIdx, seen: &mut Vec<SlotIdx>) -> bool {
		if seen.contains(&slot) {
			return false;
		}
		seen.push(slot);
		let Some(h) = self.ex.runs[run].held(slot) else {
			return false;
		};
		if h.authored {
			return true;
		}
		let program = &self.cx.program.runs[run];
		let assigned = program
			.step_of_slot
			.get(&slot)
			.is_some_and(|&at| matches!(program.steps[at].event, Event::Assign(_)));
		assigned
			&& self.cx.km.slots[slot]
				.initial_value
				.constant_leaves()
				.filter_map(|c| self.cx.km.index_of(c))
				.any(|at| at != slot && self.influenced(run, at, seen))
	}

	pub(crate) fn gate(&mut self, run: RunIdx, slot: SlotIdx) {
		let span = self.cx.km.slots[slot].declared_span;
		let same_assignment = |&(r, s): &(RunIdx, SlotIdx)| {
			r == run
				&& (s == slot
					|| (span != Span::default() && self.cx.km.slots[s].declared_span == span))
		};
		if self.gated.iter().any(same_assignment)
			|| self.ex.runs[run]
				.halted
				.as_ref()
				.is_some_and(|halt| halt.slot == slot)
		{
			return;
		}
		let Some(h) = self.ex.runs[run].held(slot) else {
			return;
		};
		let Value::Primitive(p) = &h.pre else {
			return;
		};
		if !p.instance_check {
			return;
		}
		let principal = self.cx.program.runs[run].name.clone();
		let installed: Vec<String> = self.ex.runs[run]
			.env
			.iter_enumerated()
			.filter(|(_, held)| held.as_ref().is_some_and(|h| h.installed.is_some()))
			.map(|(s, _)| self.cx.km.slots[s].constant.to_string())
			.chain(std::iter::once(self.cx.km.slots[slot].constant.to_string()))
			.collect();
		let hidden: Vec<&str> = installed.iter().map(String::as_str).collect();
		let shown = self.spelled(&h.pre, &hidden);
		let mut step = TraceStep::new(
			StepKind::Gate,
			prose!(
				"{}'s {} passes — the attacker controls one of its inputs.",
				Prose::principal(&principal),
				shown
			),
		);
		step.principal = Some(principal);
		self.gated.push((run, slot));
		self.steps.push(step);
	}

	fn run_name(&self, run: RunIdx) -> Prose {
		Prose::principal(&self.cx.program.runs[run].name)
	}

	fn shown(&self, slot: SlotIdx, value: &Value) -> Prose {
		let own = self.cx.km.slots[slot].constant.to_string();
		self.spelled(value, &[&own])
	}

	pub(crate) fn conclude(&mut self, q: &Query, v: &Violation) -> (Prose, Option<Subtype>) {
		let km = self.cx.km;
		let text = match v {
			Violation::Disclosed { run, slot, value } => return self.disclosed(*run, *slot, value),
			Violation::Forged {
				run,
				slot,
				value,
				used,
			} => {
				self.gate(*run, *used);
				let program = self.cx.program;
				let rebound = program
					.sends(&self.ex.sent)
					.find(|&(_, delivery, s, v)| {
						let from = program.runs[delivery.sender].id;
						v.equivalent(value, true)
							&& km.same_actor(from, q.message.sender)
							&& !km.interchangeable_for(
								from,
								q.message.sender,
								s,
								Some(program.runs[delivery.recipient].id),
							)
					})
					.map(|(_, delivery, _, _)| delivery.sender);
				match rebound {
					Some(other) => prose!(
						"{} ({}), which {} sent only in {}, under another scenario binding, is successfully used in {} within {}'s state.",
						Prose::term(&km.slots[*slot].constant),
						self.shown(*slot, value),
						Prose::principal(&q.message.sender_name),
						self.run_name(other),
						self.declared(*used),
						self.run_name(*run)
					),
					None => prose!(
						"{} ({}), sent by {} and not by {}, is successfully used in {} within {}'s state.",
						Prose::term(&km.slots[*slot].constant),
						self.shown(*slot, value),
						attacker(),
						Prose::principal(&q.message.sender_name),
						self.declared(*used),
						self.run_name(*run)
					),
				}
			}
			Violation::Replayed {
				run,
				slot,
				value,
				used,
				emissions,
				acceptances,
			} => {
				self.gate(*run, *used);
				let subtype =
					if recipient_contributed(&km.slots[*slot].constant, km, q.message.recipient) {
						Subtype::DuplicateAcceptance
					} else {
						Subtype::ReplayableFirstFlight
					};
				let text = self.replayed(q, *run, *slot, value, *used, [*emissions, *acceptances]);
				return (text, Some(subtype));
			}
			Violation::Substituted {
				run,
				slot,
				sender,
				used,
			} => {
				self.received(*run, *slot, *sender);
				prose!(
					"{}, sent by {} and not by {}, is successfully used in {} within {}'s state.",
					Prose::term(&km.slots[*slot].constant),
					self.run_name(*sender),
					Prose::principal(&q.message.sender_name),
					self.declared(*used),
					self.run_name(*run)
				)
			}
			Violation::Stale {
				run,
				slot,
				value,
				used,
				repeated,
			} => self.stale(*run, *slot, value, *used, *repeated),
			Violation::Linked { link, resolved } => {
				self.resolves(resolved);
				self.linked(link, resolved);
				let [a, b] = [&resolved[0].0, &resolved[1].0].map(ToString::to_string);
				prose!(
					"{} links {} and {} {}.",
					attacker(),
					Prose::term(&a),
					Prose::term(&b),
					link.describe(|v| self.term(v, &[&a, &b]))
				)
			}
			Violation::Differ { resolved } => {
				self.resolves(resolved);
				prose!(
					"{} are not equivalent.",
					Prose::join(
						&q.constants
							.iter()
							.map(|c| Prose::term(&c.name))
							.collect::<Vec<_>>(),
						", "
					)
				)
			}
		};
		(text, None)
	}

	fn stale(
		&mut self,
		run: RunIdx,
		slot: SlotIdx,
		value: &Value,
		used: SlotIdx,
		repeated: Option<RunIdx>,
	) -> Prose {
		let constant = Prose::term(&self.cx.km.slots[slot].constant);
		let Some(other) = repeated else {
			self.built_from(slot, value);
			return prose!(
				"{} ({}) is used by {} in {} despite not being a fresh value.",
				constant,
				self.shown(slot, value),
				self.run_name(run),
				self.declared(used)
			);
		};
		self.gate(run, used);
		prose!(
			"{} ({}) is used by {} in {}, and {} accepts the same value: the attacker keeps \
			 it the same across sessions, so it is not fresh.",
			constant,
			self.shown(slot, value),
			self.run_name(run),
			self.declared(used),
			self.run_name(other)
		)
	}

	fn disclosed(&mut self, run: RunIdx, slot: SlotIdx, value: &Value) -> (Prose, Option<Subtype>) {
		let km = self.cx.km;
		self.public(value);
		self.explain(value, self.ex.order.len());
		let constant = Prose::term(&km.slots[slot].constant);
		let value_shown = self.shown(slot, value);
		if !value.equivalent(&super::unlink::honest_reduct(km, slot), true)
			&& !carries_a_secret(value, km)
		{
			let text = prose!(
				"{} ({}) is obtained by {}, but that is the value the \
				 attacker put there: it carries nothing {} generated or holds privately, so the \
				 honest {} is not shown to be disclosed.",
				constant,
				value_shown,
				attacker(),
				self.run_name(run),
				constant
			);
			return (text, Some(Subtype::AttackerSuppliedValue));
		}
		(
			prose!(
				"{} ({}) is obtained by {}.",
				constant,
				value_shown,
				attacker()
			),
			None,
		)
	}

	fn replayed(
		&self,
		q: &Query,
		run: RunIdx,
		slot: SlotIdx,
		value: &Value,
		used: SlotIdx,
		[emissions, acceptances]: [usize; 2],
	) -> Prose {
		let axis = self.replayed_from(run, slot, value).unwrap_or("run");
		let times = |n: usize| match n {
			1 => "once".to_string(),
			2 => "twice".to_string(),
			n => format!("{n} times"),
		};
		let s = Prose::principal(copy_base_name(&q.message.sender_name));
		let r = Prose::principal(copy_base_name(&q.message.recipient_name));
		prose!(
			"{} ({}), which {} sent in another {} and not in this one, is \
			 successfully used in {} within {}'s state: {} sent it {}, {} accepts it \
			 {}, so agreement is not injective.",
			Prose::term(&self.cx.km.slots[slot].constant),
			self.shown(slot, value),
			s,
			axis,
			self.declared(used),
			self.run_name(run),
			s,
			times(emissions),
			r,
			times(acceptances)
		)
	}

	pub(crate) fn trace(&self) -> String {
		self.steps
			.iter()
			.enumerate()
			.map(|(i, step)| format!("{}. {}", i + 1, &*step.text))
			.collect::<Vec<_>>()
			.join("\n")
	}
}

fn carries_a_secret(v: &Value, km: &ProtocolTrace) -> bool {
	v.constant_leaves()
		.any(|c| super::unlink::declared_secret(c, km))
}

fn recipient_contributed(c: &Constant, km: &ProtocolTrace, recipient: PrincipalId) -> bool {
	crate::protocol::trace::resolve_trace_constant(c, km)
		.constant_leaves()
		.any(|inner| {
			km.index_of(inner).is_some_and(|i| {
				let slot = &km.slots[i];
				slot.constant.fresh && km.same_actor(slot.creator, recipient)
			})
		})
}

fn whole(member: &Value, plaintext: &Value) -> bool {
	masked(member).is_some_and(|own| own.equivalent(plaintext, true))
}
