/* SPDX-FileCopyrightText: (c) 2019-2026 Nadim Kobeissi <nadim@symbolic.software>
 * SPDX-License-Identifier: GPL-3.0-only */

use std::sync::Arc;

use super::decomposition::{inverts_through, revealed_oracles};
use super::shapes::rewrite_shapes_from;
use super::{Deducer, match_each, refine_check};
use crate::primitive::{
	Capability, RewriteRule, commutativity_rule, commutativity_swap, is_tuple, reuse_rule,
	rewrite_rule,
};
use crate::solve::matching::{match_values, unifiers};
use crate::solve::vars::{
	Substitution, apply, as_var, contains_var, dedupe, remove_local_bindings,
};
use crate::term::{Primitive, Value, VariableId};
use crate::theory::{forgery, keystream, reused_pair, same_fixed};
use crate::util::IdMap;

fn shapes_a_variable(v: &Value) -> bool {
	crate::term::subterms(v).any(|term| match term {
		Value::Primitive(p) => {
			(rewrite_rule(p.id).is_some()
				|| commutativity_rule(p.id).is_some()
				|| crate::primitive::is_projection(p.id)
				|| crate::primitive::is_equality(p.id))
				&& p.arguments.iter().any(contains_var)
		}
		Value::Constant(_) | Value::Variable(_) => false,
	})
}

fn may_yield(term: &Value, goal: &Value) -> bool {
	let Value::Primitive(p) = term else {
		return true;
	};
	if rewrite_rule(p.id).is_some() || crate::primitive::is_projection(p.id) {
		return true;
	}
	match goal {
		Value::Variable(_) => true,
		Value::Constant(_) => false,
		Value::Primitive(q) => {
			crate::primitive::is_projection(q.id) || (q.id == p.id && q.output == p.output)
		}
	}
}

fn abstract_oracles(
	v: &Value,
	oracles: &[(Arc<Primitive>, Value)],
	memo: &mut IdMap<usize, Value>,
) -> Value {
	let Value::Primitive(p) = v else {
		return v.clone();
	};
	if let Some((_, placeholder)) = oracles.iter().find(|(oracle, _)| Arc::ptr_eq(oracle, p)) {
		return placeholder.clone();
	}
	let key = Arc::as_ptr(p) as usize;
	if let Some(hit) = memo.get(&key) {
		return hit.clone();
	}
	let arguments = p
		.arguments
		.iter()
		.map(|argument| abstract_oracles(argument, oracles, memo))
		.collect();
	let out = Value::Primitive(Arc::new(p.with_arguments(arguments)));
	memo.insert(key, out.clone());
	out
}

impl<'a> Deducer<'a> {
	pub(super) fn solve_by_reuse(
		&self,
		target: &Primitive,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		let Some(rule) = reuse_rule(target.id) else {
			return;
		};
		let supplied: Vec<usize> = (0..target.arguments.len())
			.filter(|i| !rule.forgeable.contains(i))
			.collect();
		if let Some(at) = rule.masked {
			let kept: Vec<usize> = rule.fixed.iter().copied().chain([at]).collect();
			let open: Vec<usize> = supplied.iter().copied().filter(|&i| i != at).collect();
			for member in self.retaggable(target) {
				out.extend(self.reshape(target, member, &kept, &open, s));
			}
			let mut groups: Vec<Vec<&Primitive>> = Vec::new();
			for member in self.retaggable(target).filter(|member| {
				self.attacker.reused.iter().any(|pair| {
					pair.iter().any(|m| {
						matches!(m, Value::Primitive(q) if crate::term::equivalence::equivalent_primitives(q, member, true))
					})
				})
			}) {
				match groups.iter_mut().find(|group| {
					rule.fixed.iter().all(|&f| {
						match (group[0].arguments.get(f), member.arguments.get(f)) {
							(Some(x), Some(y)) => x.equivalent(y, true),
							_ => false,
						}
					})
				}) {
					Some(group) => group.push(member),
					None => groups.push(vec![member]),
				}
			}
			for group in &groups {
				if rule.fixed.iter().all(|&f| {
					group[0]
						.arguments
						.get(f)
						.is_some_and(|a| self.obtainable(a))
				}) {
					continue;
				}
				let mut frontier = vec![s.clone()];
				for &f in &rule.fixed {
					frontier = match_each(&target.arguments[f], &group[0].arguments[f], &frontier);
				}
				let mut under: Vec<&Value> = Vec::new();
				for plaintext in group.iter().filter_map(|m| m.arguments.get(at)) {
					if !under.iter().any(|seen| seen.equivalent(plaintext, true)) {
						under.push(plaintext);
					}
				}
				let mut next = Vec::new();
				for candidate in &frontier {
					self.rewrite_masked(&target.arguments[at], &under, candidate, &mut next);
				}
				frontier = dedupe(next);
				for &i in &open {
					if frontier.is_empty() {
						break;
					}
					frontier = self.solve_each(&target.arguments[i], &frontier);
				}
				out.extend(frontier);
			}
		}
		let mut offered: Vec<&Value> = Vec::new();
		for pair in self.attacker.reused.iter() {
			let Value::Primitive(held) = &pair[0] else {
				continue;
			};
			if held.id != target.id || held.arguments.len() != target.arguments.len() {
				continue;
			}
			if self.attacker.knows(&pair[0]).is_none() || self.attacker.knows(&pair[1]).is_none() {
				continue;
			}
			if (rule.masked.is_none() || keystream(held, self.attacker).is_some())
				&& !offered.iter().any(|seen| same_fixed(seen, &pair[0]))
			{
				offered.push(&pair[0]);
				out.extend(self.reshape(target, held, &rule.fixed, &supplied, s));
			}
		}
	}

	fn rewrite_masked(
		&self,
		want: &Value,
		under: &[&Value],
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		let applied = apply(want, s);
		let Value::Primitive(tuple) = &applied else {
			return;
		};
		if !is_tuple(tuple.id) {
			return;
		}
		let columns: Vec<Vec<&Value>> = (0..tuple.arguments.len())
			.map(|i| {
				let mut column: Vec<&Value> = Vec::new();
				for field in under
					.iter()
					.filter_map(|v| crate::theory::fields(v, &applied)?.get(i))
				{
					if !column.iter().any(|seen| seen.equivalent(field, true)) {
						column.push(field);
					}
				}
				column
			})
			.collect();
		if columns.iter().any(Vec::is_empty) {
			return;
		}
		for base in under {
			let Some(kept) = crate::theory::fields(base, &applied) else {
				continue;
			};
			let mut frontier = vec![(s.clone(), false)];
			for (i, field) in tuple.arguments.iter().enumerate() {
				let mut next = Vec::new();
				for (candidate, changed) in &frontier {
					let same: Vec<Substitution> = kept
						.get(i)
						.map(|own| match_values(field, own, candidate).collect())
						.unwrap_or_default();
					if same.is_empty() {
						let mut rewritten = Vec::new();
						self.rewrite_field(field, &columns[i], candidate, &mut rewritten);
						next.extend(dedupe(rewritten).into_iter().map(|r| (r, true)));
					} else {
						next.extend(same.into_iter().map(|r| (r, *changed)));
					}
				}
				frontier = next;
				if frontier.is_empty() {
					break;
				}
			}
			out.extend(
				frontier
					.into_iter()
					.filter_map(|(r, changed)| changed.then_some(r)),
			);
		}
	}

	fn rewrite_field(
		&self,
		want: &Value,
		under: &[&Value],
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		for field in under {
			out.extend(match_values(want, field, s));
		}
		if as_var(&apply(want, s)).is_none()
			&& under
				.iter()
				.any(|field| self.attacker.knows(field).is_some())
		{
			self.solve_into(want, s, out);
		}
		self.rewrite_masked(want, under, s, out);
	}

	fn retaggable(&self, target: &Primitive) -> impl Iterator<Item = &Primitive> {
		let known = &self.attacker.known;
		self.shared
			.retaggable
			.get_or_init(|| {
				let mut members: Vec<usize> =
					self.shared
						.by_head
						.iter()
						.filter(|((id, _), _)| {
							reuse_rule(*id).is_some_and(|rule| rule.masked.is_some())
						})
						.flat_map(|(_, bucket)| {
							bucket.iter().copied().filter(|&i| {
								bucket.iter().any(|&j| reused_pair(&known[i], &known[j]))
							})
						})
						.collect();
				members.sort_unstable();
				members
			})
			.iter()
			.filter_map(|&i| match known.get(i) {
				Some(Value::Primitive(p))
					if p.id == target.id && p.arguments.len() == target.arguments.len() =>
				{
					Some(p.as_ref())
				}
				_ => None,
			})
	}

	pub(super) fn solve_by_malleability(
		&self,
		target: &Primitive,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		if self.shared.capabilities.is_empty() {
			return;
		}
		let Ok(spec) = crate::primitive::spec(target.id) else {
			return;
		};
		if spec.malleable_vary.is_empty() {
			return;
		}
		let kept: Vec<usize> = (0..target.arguments.len())
			.filter(|i| !spec.malleable_vary.contains(i))
			.collect();
		for held in self.held_like(target) {
			let Value::Primitive(held) = held else {
				continue;
			};
			if held.output != target.output || held.threshold != target.threshold {
				continue;
			}
			if !self.shared.capabilities.in_force(
				held,
				Capability::Malleable,
				self.attacker.current_phase,
			) {
				continue;
			}
			out.extend(self.reshape(target, held, &kept, &spec.malleable_vary, s));
		}
	}

	fn reshape(
		&self,
		target: &Primitive,
		held: &Primitive,
		kept: &[usize],
		supplied: &[usize],
		s: &Substitution,
	) -> Vec<Substitution> {
		let mut frontier = vec![s.clone()];
		for &at in kept {
			frontier = match_each(&target.arguments[at], &held.arguments[at], &frontier);
		}
		for &at in supplied {
			let Some(want) = target.arguments.get(at) else {
				continue;
			};
			frontier = self.solve_each(want, &frontier);
			if frontier.is_empty() {
				break;
			}
		}
		frontier
	}

	pub(super) fn solve_by_wire(
		&self,
		goal: &Value,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		for term in self.shared.wire_terms.iter() {
			if contains_var(term) {
				self.solve_through(term, goal, s, out);
			}
		}
		let revealed = self
			.shared
			.revealed
			.get_or_init(|| revealed_oracles(&self.shared.wire_terms));
		for (term, given) in &revealed.oracles {
			self.solve_by_revealed(term, given, goal, s, out);
		}
		for (blocked, given) in &revealed.blocked {
			for candidate in &self.opened(given, s) {
				for (shaped, bound) in self.shape_for_decomposition(blocked, candidate) {
					for (term, given) in revealed_oracles(&[Value::Primitive(shaped)]).oracles {
						self.solve_by_revealed(&term, &given, goal, &bound, out);
					}
				}
			}
		}
	}

	fn opened(&self, given: &[Value], s: &Substitution) -> Vec<Substitution> {
		if self.opening.get() && !given.iter().all(|key| self.holds(&apply(key, s))) {
			return Vec::new();
		}
		let mut opened = vec![s.clone()];
		let opening = self.opening.replace(true);
		for required in given {
			if opened.is_empty() {
				break;
			}
			opened = self.solve_each(required, &opened);
		}
		self.opening.set(opening);
		opened
	}

	fn solve_by_revealed(
		&self,
		term: &Value,
		given: &[Value],
		goal: &Value,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		if !may_yield(term, &apply(goal, s)) {
			return;
		}
		for candidate in &self.opened(given, s) {
			self.solve_by_oracles(term, goal, candidate, out);
		}
	}

	fn solve_through(
		&self,
		term: &Value,
		goal: &Value,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		for bound in unifiers(term, goal, s) {
			out.extend(self.require_constructible(&bound, s, false));
		}
		self.solve_by_oracles(term, goal, s, out);
	}

	fn solve_by_oracles(
		&self,
		term: &Value,
		goal: &Value,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		if let Value::Primitive(p) = term
			&& let Some(rule) = rewrite_rule(p.id)
		{
			self.solve_by_oracle(p, rule, goal, s, out);
			self.solve_by_rewrite_match(p, rule, goal, s, out);
		}
		if inverts_through(term) {
			for bound in self.invert(term, goal, s) {
				out.extend(self.require_constructible(&bound, s, false));
			}
		}
		self.solve_by_nested_oracles(term, goal, s, out);
	}

	fn solve_by_nested_oracles(
		&self,
		term: &Value,
		goal: &Value,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		let Value::Primitive(top) = term else {
			return;
		};
		let mut oracles: Vec<(Arc<Primitive>, Value)> = Vec::new();
		for argument in &top.arguments {
			for sub in crate::term::subterms(argument) {
				if let Value::Primitive(p) = sub
					&& rewrite_rule(p.id)
						.is_some_and(|rule| p.arguments.get(rule.from).and_then(as_var).is_some())
					&& !oracles.iter().any(|(seen, _)| Arc::ptr_eq(seen, p))
				{
					oracles.push((Arc::clone(p), self.fresh_var()));
				}
			}
		}
		if oracles.is_empty() {
			return;
		}
		let abstracted = abstract_oracles(term, &oracles, &mut IdMap::default());
		let locals: Vec<VariableId> = oracles
			.iter()
			.filter_map(|(_, placeholder)| as_var(placeholder))
			.collect();
		for bound in unifiers(&abstracted, goal, s) {
			let mut frontier = vec![bound];
			for (p, placeholder) in &oracles {
				let Some(rule) = rewrite_rule(p.id) else {
					continue;
				};
				let Some(var_id) = p.arguments.get(rule.from).and_then(as_var) else {
					continue;
				};
				let mut next = Vec::new();
				for candidate in &frontier {
					let wanted = apply(placeholder, candidate);
					if as_var(&wanted).is_some() {
						next.extend(unifiers(
							placeholder,
							&Value::Primitive(Arc::clone(p)),
							candidate,
						));
						continue;
					}
					for (shape, shaped) in self.rewrite_shapes_yielding(p, rule, &wanted, candidate)
					{
						self.bind_from_shape(&shape, &var_id, &shaped, false, &mut next);
					}
				}
				frontier = dedupe(next);
			}
			for candidate in frontier {
				let candidate = remove_local_bindings(candidate, &locals);
				out.extend(self.require_constructible(&candidate, s, false));
			}
		}
	}

	pub(super) fn solve_by_rewrite_match(
		&self,
		p: &Primitive,
		rule: &RewriteRule,
		goal: &Value,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		let Some(Value::Primitive(inner)) = p.arguments.get(rule.from) else {
			return;
		};
		if inner.id != rule.id
			|| rule
				.from_output
				.is_some_and(|output| inner.output != output)
		{
			return;
		}
		for current in match_values(&rule.to.apply(inner), goal, s) {
			let refined = refine_check(p, &current);
			for shape in
				rewrite_shapes_from(&refined, rule, |at| inner.arguments[at].clone(), false)
			{
				for bound in unifiers(&p.arguments[rule.from], &shape, &current) {
					out.extend(self.require_constructible(&bound, s, false));
				}
			}
		}
	}

	fn solve_by_oracle(
		&self,
		p: &Primitive,
		rule: &RewriteRule,
		goal: &Value,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		let Some(var_id) = p.arguments.get(rule.from).and_then(as_var) else {
			return;
		};
		for (shape, bound) in self.rewrite_shapes_yielding(p, rule, goal, s) {
			self.bind_from_shape(&shape, &var_id, &bound, false, out);
		}
	}

	pub(super) fn solve_primitive(
		&self,
		p: &Primitive,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		let before = out.len();
		self.solve_primitive_arguments(p, s, out);
		match commutativity_swap(p) {
			Some(swapped) => self.solve_primitive_arguments(&swapped, s, out),
			None if out.len() == before => self.solve_by_commuting(p, s, out),
			None => {}
		}
		if p.arguments.iter().any(contains_var) {
			let term = Value::Primitive(Arc::new(p.clone()));
			for bound in self.satisfy_check_shaped(p, s, true) {
				let applied = apply(&term, &bound);
				let reduced = crate::theory::reduce_once(&applied);
				if !applied.equivalent(&reduced, true) {
					self.solve_into(&reduced, &bound, out);
				}
			}
		}
	}

	fn solve_by_commuting(&self, p: &Primitive, s: &Substitution, out: &mut Vec<Substitution>) {
		let Some(rule) = commutativity_rule(p.id) else {
			return;
		};
		let Some(wrapped) = p.arguments.get(rule.wrapped) else {
			return;
		};
		if !contains_var(wrapped) {
			return;
		}
		let required = Value::primitive(rule.constructor, vec![self.fresh_var()], 0);
		let term = Value::Primitive(Arc::new(p.clone()));
		for bound in self.invert(wrapped, &required, s) {
			for shaped in self.require_constructible(&bound, s, false) {
				let reduced = crate::theory::reduce_once(&apply(&term, &shaped));
				if let Value::Primitive(q) = &reduced
					&& let Some(swapped) = commutativity_swap(q)
				{
					self.solve_primitive_arguments(&swapped, &shaped, out);
				}
			}
		}
	}

	fn solve_primitive_arguments(
		&self,
		p: &Primitive,
		s: &Substitution,
		out: &mut Vec<Substitution>,
	) {
		let capabilities = self.shared.capabilities;
		let forgeable_secret =
			capabilities.forgeable_secret_position(p, self.attacker.current_phase);
		let secret_position = crate::primitive::spec(p.id)
			.ok()
			.and_then(|spec| spec.forgeable_secret);
		let by_reuse = forgery(p, capabilities, self.attacker).map_or_else(Vec::new, |f| f.exempt);
		let (shaping, carried): (Vec<usize>, Vec<usize>) =
			(0..p.arguments.len()).partition(|&i| shapes_a_variable(&p.arguments[i]));
		let mut frontier = vec![s.clone()];
		for i in shaping.into_iter().chain(carried) {
			let arg = &p.arguments[i];
			let exempt = Some(i) == forgeable_secret || by_reuse.contains(&i);
			let mut next = Vec::new();
			for candidate in &frontier {
				self.solve_into(arg, candidate, &mut next);
			}
			if exempt {
				next.extend(frontier.iter().cloned());
			} else if Some(i) == secret_position && !capabilities.is_empty() {
				for secret in capabilities.forgeable_secrets(p.id, self.attacker.current_phase) {
					for candidate in &frontier {
						next.extend(match_values(arg, secret, candidate));
					}
				}
			}
			if next.is_empty() {
				return;
			}
			frontier = dedupe(next);
		}
		out.extend(frontier);
	}
}
