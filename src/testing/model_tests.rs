/* SPDX-FileCopyrightText: (c) 2019-2026 Nadim Kobeissi <nadim@symbolic.software>
 * SPDX-License-Identifier: GPL-3.0-only */

const ATTACK_IS_REPORTED_WITHOUT_A_TRACE: [(&str, usize); 0] = [];

const HEADER_OMITS_THE_ONE_SESSION_RESULT: [&str; 0] = [];

const MODELS_WITHOUT_A_STATED_RESULT: usize = 101;

const SWEPT_MODELS_OUTSIDE_EXAMPLES_TEST: [&str; 38] = [
	"examples/epassport/bac.vp",
	"examples/epassport/eac_bac.vp",
	"examples/epassport/eac_bac_unbound.vp",
	"examples/epassport/inspect_aa.vp",
	"examples/epassport/inspect_ca.vp",
	"examples/epassport/inspect_pa.vp",
	"examples/epassport/inspect_ta.vp",
	"examples/epassport/pace.vp",
	"examples/epassport/track_bac.vp",
	"examples/epassport/track_bac_unknown_mrz.vp",
	"examples/epassport/track_pace.vp",
	"examples/epassport/remote_aa.vp",
	"examples/epassport/remote_aa_bound.vp",
	"examples/epassport/remote_aa_private_nfc.vp",
	"examples/epassport/remote_aa_bound_private_nfc.vp",
	"examples/transport-layer/tls13-0rtt.vp",
	"examples/transport-layer/piknik.vp",
	"examples/transport-layer/needham-schroeder.vp",
	"examples/transport-layer/firefox-sync.vp",
	"examples/contact-tracing/lc-dp-3t.vp",
	"examples/contact-tracing/cen.vp",
	"examples/messaging/simplex_smp.vp",
	"examples/messaging/simplex_xrcp.vp",
	"examples/messaging/simplex_pqdr.vp",
	"examples/messaging/simplex_ratchet_sync.vp",
	"examples/messaging/simplex_shortlink.vp",
	"examples/messaging/simplex_proxy.vp",
	"examples/messaging/simplex_xftp.vp",
	"examples/messaging/simplex_ntf.vp",
	"examples/messaging/scuttlebutt.vp",
	"examples/messaging/signal.vp",
	"examples/messaging/userbase.vp",
	"examples/hpke/hpke_auth.vp",
	"examples/hpke/hpke_auth_kci.vp",
	"examples/hpke/hpke_auth_kci_signed.vp",
	"examples/hpke/hpke_base.vp",
	"examples/hpke/hpke_psk_pq.vp",
	"examples/silly/cloudbackup.vp",
];

pub(crate) fn swept_models() -> Vec<(String, String)> {
	let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/test");
	let mut out: Vec<(String, String)> = std::fs::read_dir(&dir)
		.expect("read examples/test")
		.flatten()
		.map(|e| e.path())
		.filter(|p| p.extension().is_some_and(|x| x == "vp"))
		.map(|p| {
			(
				p.file_name()
					.unwrap_or_default()
					.to_string_lossy()
					.into_owned(),
				format!(
					"examples/test/{}",
					p.file_name().unwrap_or_default().to_string_lossy()
				),
			)
		})
		.collect();
	for path in SWEPT_MODELS_OUTSIDE_EXAMPLES_TEST {
		let name = path.rsplit('/').next().unwrap_or(path).to_string();
		out.push((name, path.to_string()));
	}
	out.sort();
	out
}

fn message_legs(source: &str) -> Vec<(String, String, String, bool)> {
	let mut stripped = String::new();
	let mut chars = source.chars().peekable();
	let mut in_block = false;
	while let Some(c) = chars.next() {
		if in_block {
			if c == '*' && chars.peek() == Some(&'/') {
				chars.next();
				in_block = false;
			}
			continue;
		}
		if c == '/' && chars.peek() == Some(&'*') {
			chars.next();
			in_block = true;
			continue;
		}
		if c == '/' && chars.peek() == Some(&'/') {
			for n in chars.by_ref() {
				if n == '\n' {
					stripped.push('\n');
					break;
				}
			}
			continue;
		}
		stripped.push(c);
	}
	let mut legs = Vec::new();
	for line in stripped.lines() {
		let line = line.trim();
		let arrow = if let Some(i) = line.find("->") {
			(i, 2)
		} else if let Some(i) = line.find('\u{2192}') {
			(i, '\u{2192}'.len_utf8())
		} else {
			continue;
		};
		let sender = line[..arrow.0].trim();
		let rest = &line[arrow.0 + arrow.1..];
		let Some(colon) = rest.find(':') else {
			continue;
		};
		let recipient = rest[..colon].trim();
		if sender.is_empty() || recipient.is_empty() || sender.contains(char::is_whitespace) {
			continue;
		}
		if recipient.contains(char::is_whitespace) || recipient.contains('[') {
			continue;
		}
		for item in rest[colon + 1..].split(',') {
			let item = item.trim();
			if item.is_empty() {
				continue;
			}
			let guarded = item.starts_with('[');
			let name = item.trim_matches(|c| c == '[' || c == ']').trim();
			legs.push((
				sender.to_lowercase(),
				recipient.to_lowercase(),
				name.to_lowercase(),
				guarded,
			));
		}
	}
	legs
}

fn stated_result_codes(source: &str) -> Vec<String> {
	let Some(line) = source
		.lines()
		.map(|l| l.trim())
		.find(|l| l.starts_with("// Expected:"))
	else {
		return Vec::new();
	};
	let mut out = Vec::new();
	for token in line.split(|c: char| !c.is_ascii_alphanumeric()) {
		let bytes = token.as_bytes();
		if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
			continue;
		}
		if bytes.chunks(2).all(|pair| {
			matches!(pair[0], b'c' | b'a' | b'f' | b'u' | b'e') && matches!(pair[1], b'0' | b'1')
		}) {
			out.push(token.to_string());
		}
	}
	out.sort();
	out.dedup();
	out
}

fn expansion_base(name: &str) -> String {
	name.split(['#', '@'])
		.next()
		.unwrap_or(name)
		.trim()
		.to_lowercase()
}

#[derive(Default)]
struct Swept {
	traceless: Vec<(String, usize)>,
	incoherent: Vec<String>,
	header_problems: Vec<String>,
	unstated: Vec<String>,
	documented: usize,
	undocumented: usize,
}

fn sweep_model(model: &str, path: &str) -> Swept {
	let mut swept = Swept::default();
	let source = std::fs::read_to_string(path)
		.unwrap_or_else(|e| panic!("the sweep lists {path}, which cannot be read: {e}"));
	let Ok((two, two_code)) = crate::verify::verify(path) else {
		return swept;
	};
	let (one, one_code) = crate::verify::verify_with_sessions(path, 1)
		.unwrap_or_else(|e| panic!("{model} analyses at two sessions but not at one: {e}"));
	let legs = message_legs(&source);
	let stated = stated_result_codes(&source);
	if stated.is_empty() {
		swept.undocumented += 1;
	} else {
		swept.documented += 1;
		if !stated.contains(&two_code) {
			swept.header_problems.push(format!(
				"{}: the header says the model produces {}, but at the shipped default it \
				 produces {}",
				model,
				stated.join(" / "),
				two_code
			));
		}
		if !stated.contains(&one_code) {
			swept.unstated.push(model.to_string());
		}
		for claim in &stated {
			if *claim != one_code && *claim != two_code {
				swept.header_problems.push(format!(
					"{}: the header claims a result of {}, which the model does not produce \
					 at one session or at two (it produces {} and {})",
					model, claim, one_code, two_code
				));
			}
		}
	}
	sweep_traces(model, "one session", &one, &legs, &mut swept);
	sweep_traces(model, "two sessions", &two, &legs, &mut swept);
	swept
}

fn sweep_traces(
	model: &str,
	sessions: &str,
	results: &[crate::verify::VerifyResult],
	legs: &[(String, String, String, bool)],
	swept: &mut Swept,
) {
	for result in results.iter().filter(|r| r.resolved) {
		let summary = result.summary.as_str();
		let key = (model.to_string(), result.query_index);
		if !summary.contains("Attack trace:") {
			swept.traceless.push(key.clone());
		}
		for line in summary.lines() {
			let line = line.trim();
			let replaced = line
				.split_once("Attacker replaces ")
				.and_then(|(_, rest)| rest.split_once(" (sent by "))
				.and_then(|(names, tail)| {
					tail.split_once(") with ").map(|(route, _)| (names, route))
				});
			let replayed = line
				.split_once("Attacker replays ")
				.and_then(|(_, rest)| rest.split_once(" ("))
				.and_then(|(names, tail)| tail.split_once(") ").map(|(route, _)| (names, route)));
			let Some((names, route)) = replaced.or(replayed) else {
				continue;
			};
			let Some((_, recipient)) = route.split_once(" to ") else {
				continue;
			};
			let recipient = expansion_base(recipient);
			for name in names.split(',') {
				let name = expansion_base(name);
				let to_recipient: Vec<&(String, String, String, bool)> = legs
					.iter()
					.filter(|(_, r, n, _)| *r == recipient && *n == name)
					.collect();
				if to_recipient.is_empty() {
					swept.incoherent.push(format!(
						"{} query {} at {}: trace says the attacker replaces `{}` on a message \
						 to {}, but no message in the model carries `{}` to {}",
						model, result.query_index, sessions, name, recipient, name, recipient
					));
					continue;
				}
				if to_recipient.iter().all(|(_, _, _, g)| *g) {
					swept.incoherent.push(format!(
						"{} query {} at {}: trace says the attacker replaces `{}` on a message \
						 to {}, but every message carrying `{}` to {} guards it",
						model, result.query_index, sessions, name, recipient, name, recipient
					));
				}
			}
		}
	}
}

#[test]
fn attack_traces_keep_their_shape_and_name_only_wires_that_exist() {
	let mut traceless: Vec<(String, usize)> = Vec::new();
	let mut incoherent: Vec<String> = Vec::new();
	let mut header_problems: Vec<String> = Vec::new();
	let mut unstated: Vec<String> = Vec::new();
	let mut documented = 0usize;
	let mut undocumented = 0usize;

	let models = swept_models();
	for swept in
		crate::testing::metamorphic::spread(&models, |(model, path)| sweep_model(model, path))
	{
		traceless.extend(swept.traceless);
		incoherent.extend(swept.incoherent);
		header_problems.extend(swept.header_problems);
		unstated.extend(swept.unstated);
		documented += swept.documented;
		undocumented += swept.undocumented;
	}

	let pinned = |rows: &[(&str, usize)]| -> Vec<(String, usize)> {
		let mut v: Vec<(String, usize)> =
			rows.iter().map(|(m, i)| ((*m).to_string(), *i)).collect();
		v.sort();
		v
	};
	let sorted = |mut v: Vec<(String, usize)>| -> Vec<(String, usize)> {
		v.sort();
		v.dedup();
		v
	};

	eprintln!(
		"{} swept models analysed: {} state a result code, {} do not",
		documented + undocumented,
		documented,
		undocumented
	);
	assert!(
		header_problems.is_empty(),
		"a model's header states a result the model does not produce. The header is where the \
		 reason for a verdict is argued, so a header that disagrees with the run is either a \
		 stale claim or a verdict nobody has re-justified:\n  {}",
		header_problems.join("\n  ")
	);
	unstated.sort();
	assert_eq!(
		unstated, HEADER_OMITS_THE_ONE_SESSION_RESULT,
		"the set of headers that state a result but not the one their model produces at one \
		 session has moved. A header argues the verdict at both session counts, so a new entry \
		 is a one-session verdict nobody has justified, and an entry that no longer appears \
		 is to be deleted from the list"
	);
	assert_eq!(
		undocumented, MODELS_WITHOUT_A_STATED_RESULT,
		"the number of swept models that state no expected result code in their header has \
		 moved. A new model must say what it expects and why, so that its verdict can be \
		 checked against an intent rather than against itself; when an old model gains its \
		 header, lower the count with it"
	);
	assert!(
		incoherent.is_empty(),
		"an attack trace names a wire substitution the model cannot support:\n  {}",
		incoherent.join("\n  ")
	);
	assert_eq!(
		sorted(traceless),
		pinned(&ATTACK_IS_REPORTED_WITHOUT_A_TRACE),
		"the set of attacks reported with no trace at all has moved. A freshness or \
		 equivalence violation the honest run already exhibits needs no attacker action, but a \
		 new entry elsewhere is an attack the tool asserts and does not explain"
	);
}

#[test]
fn a_hold_carries_the_envelope_it_was_reached_under() {
	let (results, _) = crate::verify::verify_with_sessions("examples/test/hmac_ok.vp", 2)
		.expect("hmac_ok.vp analyses");
	let hold = results.iter().find(|r| !r.resolved).expect("a hold");
	assert!(hold.envelope.exhausted());
	assert_eq!(hold.envelope.sessions, 2);
	assert_eq!(
		hold.envelope.qualifier(),
		"  [search exhausted at 2 sessions]"
	);
}

#[test]
fn auto_queries_asks_more_than_the_model_wrote() {
	let (written, written_code) =
		crate::verify::verify_with_sessions("examples/test/hmac_ok.vp", 2).expect("analyses");
	let (generated, generated_code) =
		crate::verify::verify_auto_queries("examples/test/hmac_ok.vp", 2).expect("analyses");
	assert_eq!(written_code, "c0a1");
	assert_eq!(generated_code, "c0c0c0a0a0a1a1f1f1f1f1");
	assert!(generated.len() > written.len());
}

#[test]
fn test_pitoy_depth() {
	run_model("pitoy_depth.vp", "c1");
	run_model_sessions("pitoy_depth.vp", 1, "c0");
}

#[test]
fn an_oracle_can_be_handed_a_whole_earlier_message_to_open() {
	let (results, code) = crate::verify::verify("examples/test/pitoy_depth.vp").expect("analyses");
	assert_eq!(
		code, "c1",
		"the injected message nests the initiator's whole message two layers deeper \
		 than the protocol builds; the responder strips those layers itself, so a bound \
		 that reads the protocol's depth flat puts the attack out of reach"
	);
	let summary = &results[0].summary;
	assert!(
		summary.contains("m1 on the wire") && summary.contains("obtaining n"),
		"the trace has to show the held message being nested and the nonce coming \
		 out: {summary}"
	);
	let (_, single) =
		crate::verify::verify_with_sessions("examples/test/pitoy_depth.vp", 1).expect("analyses");
	assert_eq!(
		single, "c0",
		"one responder run peels one layer and returns the inner ciphertext under the \
		 attacker's key; a second run is what opens it, as it is for ProVerif"
	);
}

#[test]
fn test_injective_routed_emission_twice() {
	run_model("injective_routed_emission_twice.vp", "a1");
	run_model_sessions("injective_routed_emission_twice.vp", 1, "a0");
}

#[test]
fn a_matching_run_emission_accepted_twice_is_still_a_duplicate() {
	let report =
		crate::verify::verify_report("examples/test/injective_routed_emission_twice.vp", 2)
			.expect("analyses");
	assert!(report.results[0].resolved);
	assert_eq!(
		report.results[0].subtype,
		Some(crate::verify::Subtype::DuplicateAcceptance),
		"the matching-run exemption excuses a routed emission as a forgery, and the \
		 duplicate test compares only against honest sibling emissions; whatever routing \
		 lets a second run accept the emission also lets it accept the sibling's honest \
		 one, so the duplicate is still seen and still named as one the recipient could \
		 have told apart"
	);
}

#[test]
fn test_injective_recipient_nonce_unchecked() {
	run_model("injective_recipient_nonce_unchecked.vp", "a1");
	run_model_sessions("injective_recipient_nonce_unchecked.vp", 1, "a0");
}

#[test]
fn test_woolam_pi_pristine_pin() {
	run_model("woolam_pi_pristine_pin.vp", "a1a1");
	run_model_sessions("woolam_pi_pristine_pin.vp", 1, "a1a1");
}
#[test]
fn test_woolam_pif_pristine_pin() {
	run_model("woolam_pif_pristine_pin.vp", "a1a0");
	run_model_sessions("woolam_pif_pristine_pin.vp", 1, "a0a0");
}
#[test]
fn test_scenario_replay_is_a_replay() {
	run_model("scenario_replay_is_a_replay.vp", "a1");
	run_model_sessions("scenario_replay_is_a_replay.vp", 1, "a1");
}

#[test]
fn a_cross_scenario_replay_is_named_a_replay_not_a_forgery() {
	let report = crate::verify::verify_report("examples/test/scenario_replay_is_a_replay.vp", 1)
		.expect("analyses");
	let auth = &report.results[0];
	assert!(auth.resolved);
	assert_eq!(
		auth.subtype,
		Some(crate::verify::Subtype::ReplayableFirstFlight),
		"Alice signed m@2 herself in the other scenario's run, so delivering it to the \
		 honest Bob is a duplicate acceptance of a first flight, not a forgery; sibling \
		 groups built over the session axis alone left it labelled as one"
	);
	assert!(
		auth.summary.contains("Attacker replays m"),
		"the trace must say the flight was replayed, not replaced: a step that shows \
		 Alice signing a value must not be followed by a conclusion calling it forged:\n{}",
		auth.summary
	);
}

#[test]
fn a_duplicate_acceptance_says_whether_the_recipient_could_have_told() {
	let checked =
		crate::verify::verify_report("examples/test/injective_recipient_nonce_unchecked.vp", 2)
			.expect("analyses");
	assert!(checked.results[0].resolved);
	assert_eq!(
		checked.results[0].subtype,
		Some(crate::verify::Subtype::DuplicateAcceptance),
		"the sealed answer carries Bob's own challenge, so Bob is a recipient that could \
		 have told two acceptances apart and did not; that is a duplicate the protocol \
		 is answerable for"
	);

	let first_flight =
		crate::verify::verify_report("examples/test/session_replay_breaks_injectivity.vp", 2)
			.expect("analyses");
	assert!(first_flight.results[0].resolved);
	assert_eq!(
		first_flight.results[0].subtype,
		Some(crate::verify::Subtype::ReplayableFirstFlight),
		"a first flight the recipient contributed nothing to can be taken twice by any \
		 run of it, so the duplicate is reported as the weaker finding it is"
	);

	let zero_rtt = crate::verify::verify_report("examples/transport-layer/tls13-0rtt.vp", 2)
		.expect("analyses");
	let early = zero_rtt
		.results
		.iter()
		.find(|r| r.resolved && r.query.kind == crate::syntax::QueryKind::Authentication)
		.expect("the 0-RTT replay is still reported");
	assert_eq!(
		early.subtype,
		Some(crate::verify::Subtype::ReplayableFirstFlight),
		"RFC 9846 section 2.3 names non-replay as a property 0-RTT does not have. That \
		 replay is exactly a first flight with no recipient-generated context, which is \
		 why the distinction is a label on the verdict and not a reason to withhold it: \
		 silencing context-free duplicates was measured to silence this one too"
	);

	let single =
		crate::verify::verify_report("examples/test/injective_recipient_nonce_unchecked.vp", 1)
			.expect("analyses");
	assert!(
		!single.results[0].resolved,
		"at one session the matching-run exemption holds: Alice honestly sealed what \
		 the attacker fed her, and Bob accepted that once"
	);
}

#[test]
fn test_halted_use_is_not_acceptance() {
	run_model("halted_use_is_not_acceptance.vp", "a0");
	run_model_sessions("halted_use_is_not_acceptance.vp", 1, "a0");
}

#[test]
fn test_history_closure_incompatible() {
	run_model("history_closure_incompatible.vp", "c0c1c1a0a1f0f1e1e1");
	run_model_sessions("history_closure_incompatible.vp", 1, "c0c1c1a0a1f0f1e1e1");
}

#[test]
fn the_closure_does_not_combine_reads_from_incompatible_executions() {
	let (_, closure) =
		crate::verify::verify("examples/test/history_closure_incompatible.vp").expect("analyses");
	let (results, weakened) =
		crate::verify::verify("examples/test/junglegym_hybrid_pq.vp").expect("analyses");
	assert_eq!(
		closure, "c0c1c1a0a1f0f1e1e1",
		"the seed is learned only where Bob was handed the attacker's key, and sealed \
		 exists only where he was handed the honest one; a root built from the first \
		 must not open a ciphertext from the second, and nothing separates the two \
		 steps but a rule inside the closure"
	);
	assert_eq!(
		weakened, "c1c1c1a0a1f0f1e1e1",
		"the same model with `PUBKEY[weak from phase 3]` hands over alice_eph, which \
		 decapsulates the honest kem_ct in one execution, so the payload is genuinely lost"
	);
	let payload = results
		.iter()
		.find(|r| {
			r.query
				.constants
				.first()
				.is_some_and(|c| &*c.name == "payload")
		})
		.expect("the payload query");
	assert!(
		payload
			.summary
			.contains("breaks alice_ephpk under the declared `weak` assumption")
			&& !payload.summary.contains("Attacker replaces")
			&& !payload.summary.contains("Attacker replays"),
		"with the incoherent route gone the phase-3 route is what remains, and it needs \
		 no substitution at all, so its witness is the weak key broken and nothing \
		 installed: {}",
		payload.summary
	);
}

#[test]
fn test_history_incompatible_knowledge() {
	run_model("history_incompatible_knowledge.vp", "a0");
	run_model_sessions("history_incompatible_knowledge.vp", 1, "a0");
}

#[test]
fn test_history_phase_archive_third_party() {
	run_model("history_phase_archive_third_party.vp", "a0");
	run_model_sessions("history_phase_archive_third_party.vp", 1, "a0");
}

#[test]
fn test_history_compatible_oracle() {
	run_model("history_compatible_oracle.vp", "a1");
	run_model_sessions("history_compatible_oracle.vp", 1, "a1");
}

#[test]
fn every_model_in_the_corpus_is_wired_to_a_test() {
	let source = std::fs::read_to_string(concat!(
		env!("CARGO_MANIFEST_DIR"),
		"/src/testing/model_tests.rs"
	))
	.expect("read model_tests.rs");
	let mut unwired: Vec<String> = Vec::new();
	for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/test"))
		.expect("list examples/test")
	{
		let name = entry
			.expect("entry")
			.file_name()
			.to_string_lossy()
			.to_string();
		if !name.ends_with(".vp") {
			continue;
		}
		if !source.contains(&format!("\"{name}\"")) {
			unwired.push(name);
		}
	}
	unwired.sort();
	assert!(
		unwired.is_empty(),
		"every model in examples/test/ is pinned by a run_model or run_model_err test, so \
		 that its verdict cannot drift unnoticed; these are not: {unwired:?}"
	);
}

#[test]
fn test_closure_two_recipients() {
	run_model("closure_two_recipients.vp", "c1");
	run_model_sessions("closure_two_recipients.vp", 1, "c1");
}

#[test]
fn test_closure_halted_send() {
	run_model("closure_halted_send.vp", "c0c1c1");
	run_model_sessions("closure_halted_send.vp", 1, "c0c1c1");
}

#[test]
fn test_closure_route_withheld_by_halt() {
	run_model("closure_route_withheld_by_halt.vp", "c1");
	run_model_sessions("closure_route_withheld_by_halt.vp", 1, "c1");
}

#[test]
fn test_closure_cyclic_union() {
	run_model("closure_cyclic_union.vp", "c1c1c1");
	run_model_sessions("closure_cyclic_union.vp", 1, "c1c1c1");
}

#[test]
fn test_matching_run_leaked_generated_key() {
	run_model("matching_run_leaked_generated_key.vp", "a1");
	run_model_sessions("matching_run_leaked_generated_key.vp", 1, "a1");
}

#[test]
fn knowledge_from_one_execution_is_not_spent_against_another() {
	let (_, incompatible) =
		crate::verify::verify_with_sessions("examples/test/history_incompatible_knowledge.vp", 1)
			.expect("analyses");
	let (_, compatible) =
		crate::verify::verify_with_sessions("examples/test/history_compatible_oracle.vp", 1)
			.expect("analyses");
	assert_eq!(
		incompatible, "a0",
		"the substitution that lets the attacker read the sealed nonce also changes the \
		 ciphertext Bob decrypts to recover it, so no single execution both reveals the \
		 nonce and leaves Bob able to use it. The revealing message goes to a third \
		 principal, so noticing this means re-running Alice under the recorded \
		 substitution rather than comparing the slots Bob himself receives"
	);
	assert_eq!(
		compatible, "a1",
		"here the sealing key is simply leaked, so nothing the attacker did to learn the \
		 nonce disturbs what Bob is handed and the forgery is real. Dropping knowledge \
		 because it came off a message addressed elsewhere would lose it"
	);
}

#[test]
fn test_forward_transitive_relay() {
	run_model("forward_transitive_relay.vp", "f1");
	run_model_sessions("forward_transitive_relay.vp", 1, "f1");
}

#[test]
fn test_forward_relay_all_guarded() {
	run_model("forward_relay_all_guarded.vp", "f0");
	run_model_sessions("forward_relay_all_guarded.vp", 1, "f0");
}

#[test]
fn test_forward_computed_under_guard() {
	run_model("forward_computed_under_guard.vp", "f1");
	run_model_sessions("forward_computed_under_guard.vp", 1, "f1");
}

#[test]
fn test_forward_computed_guarded_input() {
	run_model("forward_computed_guarded_input.vp", "f0");
	run_model_sessions("forward_computed_guarded_input.vp", 1, "f0");
}

#[test]
fn test_forward_halted_sender_emits_nothing() {
	run_model("forward_halted_sender_emits_nothing.vp", "f0");
	run_model_sessions("forward_halted_sender_emits_nothing.vp", 1, "f0");
}

#[test]
fn test_forward_emission_is_not_a_forgery() {
	run_model("forward_emission_is_not_a_forgery.vp", "a0f1");
	run_model_sessions("forward_emission_is_not_a_forgery.vp", 1, "a0f1");
}

#[test]
fn a_guard_does_not_protect_a_sender_that_computed_on_attacker_input() {
	let (_, relayed) =
		crate::verify::verify_with_sessions("examples/test/forward_transitive_relay.vp", 1)
			.expect("analyses");
	let (_, closed) =
		crate::verify::verify_with_sessions("examples/test/forward_relay_all_guarded.vp", 1)
			.expect("analyses");
	assert_eq!(
		relayed, "f1",
		"one unguarded leg decides the value two guarded relays later, so the guard on \
		 Dave's own incoming leg protects nothing; the substitution has to be followed \
		 through every forwarder rather than one hop"
	);
	assert_eq!(
		closed, "f0",
		"with no unguarded leg anywhere there is no substitution to follow, and reporting \
		 one would be a value no execution produces"
	);

	let (_, computed) =
		crate::verify::verify_with_sessions("examples/test/forward_computed_under_guard.vp", 1)
			.expect("analyses");
	let (_, guarded_input) =
		crate::verify::verify_with_sessions("examples/test/forward_computed_guarded_input.vp", 1)
			.expect("analyses");
	let (_, halted) = crate::verify::verify_with_sessions(
		"examples/test/forward_halted_sender_emits_nothing.vp",
		1,
	)
	.expect("analyses");
	assert_eq!(
		computed, "f1",
		"the tag cannot be synthesised without the key and its leg is guarded, so the \
		 only route is Alice's own run emitting it under attacker-chosen input and that \
		 emission being delivered"
	);
	assert_eq!(
		guarded_input, "f0",
		"guard the input too and the sender has no reason to compute anything else, so a \
		 forwarded emission must carry no attack"
	);
	assert_eq!(
		halted, "f0",
		"a run that halts before its send emitted nothing, so there is nothing to carry"
	);
}

#[test]
fn test_conf_attacker_supplied_value() {
	run_model("conf_attacker_supplied_value.vp", "c1c0");
	run_model_sessions("conf_attacker_supplied_value.vp", 1, "c1c0");
}

#[test]
fn test_conf_forced_key_is_a_real_disclosure() {
	run_model("conf_forced_key_is_a_real_disclosure.vp", "c1");
	run_model_sessions("conf_forced_key_is_a_real_disclosure.vp", 1, "c1");
}

#[test]
fn a_confidentiality_break_says_whether_the_value_was_the_attackers_own() {
	let supplied = crate::verify::verify_report("examples/test/conf_attacker_supplied_value.vp", 1)
		.expect("analyses");
	assert_eq!(
		supplied.results[0].subtype,
		Some(crate::verify::Subtype::AttackerSuppliedValue),
		"the attacker learns nil because it put nil there; the honest value was never \
		 shown to leak, and a report that reads the same as a real disclosure is the \
		 thing under test"
	);
	assert!(supplied.results[0].resolved);
	assert!(!supplied.results[1].resolved);
	assert!(
		supplied.results[0]
			.conclusion
			.contains("is not shown to be disclosed")
	);

	let forced =
		crate::verify::verify_report("examples/test/conf_forced_key_is_a_real_disclosure.vp", 1)
			.expect("analyses");
	assert!(forced.results[0].resolved);
	assert_eq!(
		forced.results[0].subtype, None,
		"a session key the attacker forced still carries Bob's own generated exponent, so \
		 it is a genuine disclosure and must not be qualified away"
	);

	let none_flagged = swept_models().into_iter().all(|(_, path)| {
		crate::verify::verify_report(&path, 1)
			.map(|report| {
				report.results.iter().all(|r| {
					r.subtype != Some(crate::verify::Subtype::AttackerSuppliedValue)
						|| path.contains("conf_attacker_supplied_value")
				})
			})
			.unwrap_or(true)
	});
	assert!(
		none_flagged,
		"every other confidentiality break in the corpus reaches a value that carries \
		 something generated or held privately, so the qualifier must stay off them"
	);
}

#[test]
fn test_matching_run_routing() {
	run_model("matching_run_routing.vp", "a1");
	run_model_sessions("matching_run_routing.vp", 1, "a0");
}

#[test]
fn test_matching_run_two_inputs() {
	run_model("matching_run_two_inputs.vp", "a1");
	run_model_sessions("matching_run_two_inputs.vp", 1, "a0");
}

#[test]
fn test_matching_run_nested_term() {
	run_model("matching_run_nested_term.vp", "a1");
	run_model_sessions("matching_run_nested_term.vp", 1, "a0");
}

#[test]
fn test_matching_run_forged_unguarded() {
	run_model("matching_run_forged_unguarded.vp", "a1");
	run_model_sessions("matching_run_forged_unguarded.vp", 1, "a1");
}

#[test]
fn test_matching_run_forged_not_emitted() {
	run_model("matching_run_forged_not_emitted.vp", "a1");
	run_model_sessions("matching_run_forged_not_emitted.vp", 1, "a1");
}

#[test]
fn test_matching_run_constructed_not_emitted() {
	run_model("matching_run_constructed_not_emitted.vp", "a1");
	run_model_sessions("matching_run_constructed_not_emitted.vp", 1, "a1");
}

#[test]
fn test_matching_run_halts_before_send() {
	run_model("matching_run_halts_before_send.vp", "a1");
	run_model_sessions("matching_run_halts_before_send.vp", 1, "a1");
}

#[test]
fn test_matching_run_unreached_send() {
	run_model("matching_run_unreached_send.vp", "a1");
	run_model_sessions("matching_run_unreached_send.vp", 1, "a1");
}

#[test]
fn test_matching_run_unreached_send_checked_first() {
	run_model("matching_run_unreached_send_checked_first.vp", "a1");
	run_model_sessions("matching_run_unreached_send_checked_first.vp", 1, "a1");
}

#[test]
fn test_matching_run_recipient_halt() {
	run_model("matching_run_recipient_halt.vp", "a1a1");
	run_model_sessions("matching_run_recipient_halt.vp", 1, "a0a1");
}

#[test]
fn test_matching_run_independent_source() {
	run_model("matching_run_independent_source.vp", "a1");
	run_model_sessions("matching_run_independent_source.vp", 1, "a1");
}

#[test]
fn a_matching_run_of_the_sender_is_not_an_authentication_failure() {
	let (_, routed) =
		crate::verify::verify_with_sessions("examples/test/matching_run_routing.vp", 1)
			.expect("analyses");
	let (_, forged) =
		crate::verify::verify_with_sessions("examples/test/matching_run_forged_not_emitted.vp", 1)
			.expect("analyses");
	assert_eq!(
		routed, "a0",
		"driving both deliveries of the nonce makes Alice honestly compute and send the \
		 very tag Bob accepts, so one send answers one acceptance and injective agreement \
		 holds; reporting it conflates rerouting with authoring"
	);
	assert_eq!(
		forged, "a1",
		"guarding Alice's nonce leaves no substitution that drives her into emitting the \
		 forged tag, so the exemption must not excuse a value the leaked key manufactured"
	);
}

#[test]
fn test_spore_ns_pk() {
	run_model("spore_ns_pk.vp", "c1a1a0");
	run_model_sessions("spore_ns_pk.vp", 1, "c1a1a0");
}

#[test]
fn test_scenario_three_peers_multibind() {
	run_model_sessions("scenario_three_peers_multibind.vp", 1, "c1a1");
	run_model("scenario_three_peers_multibind.vp", "c1a1");
}

#[test]
fn test_scenario_four_peers_multibind() {
	run_model("scenario_four_peers_multibind.vp", "c0a1");
	run_model_sessions("scenario_four_peers_multibind.vp", 1, "c0a0");
}

#[test]
fn test_scenario_multibind_two_honest() {
	run_model("scenario_multibind_two_honest.vp", "c0");
	run_model_sessions("scenario_multibind_two_honest.vp", 1, "c0");
}

#[test]
fn test_scenario_all_peers_corrupt() {
	run_model("scenario_all_peers_corrupt.vp", "c1");
	run_model_sessions("scenario_all_peers_corrupt.vp", 1, "c1");
}

#[test]
fn test_scenario_post_halt_no_oracle() {
	run_model("scenario_post_halt_no_oracle.vp", "c0");
	run_model_sessions("scenario_post_halt_no_oracle.vp", 1, "c0");
}

#[test]
fn test_scenario_post_halt_leak_no_oracle() {
	run_model("scenario_post_halt_leak_no_oracle.vp", "c0");
	run_model_sessions("scenario_post_halt_leak_no_oracle.vp", 1, "c0");
}

#[test]
fn test_scenario_resumed_precomputed_send() {
	run_model("scenario_resumed_precomputed_send.vp", "c1");
	run_model_sessions("scenario_resumed_precomputed_send.vp", 1, "c1");
}

#[test]
fn test_scenario_resumed_precomputed_leak() {
	run_model("scenario_resumed_precomputed_leak.vp", "c1");
	run_model_sessions("scenario_resumed_precomputed_leak.vp", 1, "c1");
}

#[test]
fn test_halted_peer_relay_holds() {
	run_model("halted_peer_relay_holds.vp", "c0");
	run_model_sessions("halted_peer_relay_holds.vp", 1, "c0");
}

#[test]
fn test_halted_peer_relay() {
	run_model("halted_peer_relay.vp", "c1");
	run_model_sessions("halted_peer_relay.vp", 1, "c1");
}

#[test]
fn test_halted_peer_precomputed_relay_holds() {
	run_model("halted_peer_precomputed_relay_holds.vp", "c0");
	run_model_sessions("halted_peer_precomputed_relay_holds.vp", 1, "c0");
}

#[test]
fn test_halted_peer_downstream_reencrypt() {
	run_model("halted_peer_downstream_reencrypt.vp", "c1");
	run_model_sessions("halted_peer_downstream_reencrypt.vp", 1, "c1");
}

#[test]
fn test_halted_peer_downstream_reencrypt_holds() {
	run_model("halted_peer_downstream_reencrypt_holds.vp", "c0");
	run_model_sessions("halted_peer_downstream_reencrypt_holds.vp", 1, "c0");
}

#[test]
fn test_bypass_keeps_other_checks_honest() {
	run_model("bypass_keeps_other_checks_honest.vp", "a1a1");
	run_model_sessions("bypass_keeps_other_checks_honest.vp", 1, "a0a1");
}

#[test]
fn test_matching_run_leaked_derived_key() {
	run_model("matching_run_leaked_derived_key.vp", "a1");
	run_model_sessions("matching_run_leaked_derived_key.vp", 1, "a1");
}

#[test]
fn test_matching_run_public_key_output() {
	run_model("matching_run_public_key_output.vp", "a1");
	run_model_sessions("matching_run_public_key_output.vp", 1, "a1");
}

#[test]
fn test_scenario_generated_identifier() {
	run_model("scenario_generated_identifier.vp", "c1");
	run_model_sessions("scenario_generated_identifier.vp", 1, "c1");
}

#[test]
fn test_scenario_generated_salt_mentioned() {
	run_model("scenario_generated_salt_mentioned.vp", "c1");
	run_model_sessions("scenario_generated_salt_mentioned.vp", 1, "c1");
}

#[test]
fn test_solver_oracle_input_prefix() {
	run_model("solver_oracle_input_prefix.vp", "a1");
	run_model_sessions("solver_oracle_input_prefix.vp", 1, "a1");
}

#[test]
fn test_solver_oracle_input_prefix_private_tag() {
	run_model("solver_oracle_input_prefix_private_tag.vp", "a1");
	run_model_sessions("solver_oracle_input_prefix_private_tag.vp", 1, "a0");
}

#[test]
fn test_solver_oracle_input_other_principal() {
	run_model("solver_oracle_input_other_principal.vp", "a1");
	run_model_sessions("solver_oracle_input_other_principal.vp", 1, "a1");
}

#[test]
fn test_solver_oracle_input_salt() {
	run_model("solver_oracle_input_salt.vp", "a1");
	run_model_sessions("solver_oracle_input_salt.vp", 1, "a1");
}

#[test]
fn test_solver_oracle_input_certifies_key() {
	run_model("solver_oracle_input_certifies_key.vp", "c1a1");
	run_model_sessions("solver_oracle_input_certifies_key.vp", 1, "c1a1");
}

#[test]
fn test_solver_oracle_input_domain_separated() {
	run_model("solver_oracle_input_domain_separated.vp", "c0a1");
	run_model_sessions("solver_oracle_input_domain_separated.vp", 1, "c0a1");
}

#[test]
fn test_threshold_reshare_is_a_new_sharing() {
	run_model_sessions("threshold_reshare_is_a_new_sharing.vp", 1, "c0");
	run_model("threshold_reshare_is_a_new_sharing.vp", "c0");
}

#[test]
fn test_unlink_forced_key_carries_no_secret() {
	run_model_sessions("unlink_forced_key_carries_no_secret.vp", 1, "u0");
	run_model("unlink_forced_key_carries_no_secret.vp", "u0");
}

#[test]
fn test_solver_oracle_chained_inputs() {
	run_model_sessions("solver_oracle_chained_inputs.vp", 1, "a1");
	run_model("solver_oracle_chained_inputs.vp", "a1");
}

#[test]
fn test_solver_oracle_chained_inputs_separated() {
	run_model_sessions("solver_oracle_chained_inputs_separated.vp", 1, "a0");
	run_model("solver_oracle_chained_inputs_separated.vp", "a0");
}

#[test]
fn test_split_delivery_relaying_recipient() {
	run_model_sessions("split_delivery_relaying_recipient.vp", 1, "e1");
	run_model("split_delivery_relaying_recipient.vp", "e1");
}

#[test]
fn test_starved_by_a_later_declarer() {
	run_model_sessions("starved_by_a_later_declarer.vp", 1, "e1");
	run_model("starved_by_a_later_declarer.vp", "e1");
}

#[test]
fn test_precondition_undelivered_input() {
	run_model("precondition_undelivered_input.vp", "c1c0");
	run_model_sessions("precondition_undelivered_input.vp", 1, "c1c0");
}

#[test]
fn test_precondition_independent_late_block() {
	run_model_sessions("precondition_independent_late_block.vp", 1, "a1a1");
	run_model("precondition_independent_late_block.vp", "a1a1");
}

#[test]
fn test_causal_foreign_receive() {
	run_model_sessions("causal_foreign_receive.vp", 1, "a0");
	run_model("causal_foreign_receive.vp", "a1");
}

#[test]
fn test_causal_foreign_receive_early() {
	run_model_sessions("causal_foreign_receive_early.vp", 1, "a1");
	run_model("causal_foreign_receive_early.vp", "a1");
}

#[test]
fn test_causal_alt_route_late_leak() {
	run_model_sessions("causal_alt_route_late_leak.vp", 1, "a0");
	run_model("causal_alt_route_late_leak.vp", "a1");
}

#[test]
fn test_causal_alt_route_early_leak() {
	run_model_sessions("causal_alt_route_early_leak.vp", 1, "a1");
	run_model("causal_alt_route_early_leak.vp", "a1");
}

#[test]
fn test_split_delivery_through_relay() {
	run_model_sessions("split_delivery_through_relay.vp", 1, "e0");
	run_model("split_delivery_through_relay.vp", "e0");
}

#[test]
fn test_split_delivery_through_open_relay() {
	run_model_sessions("split_delivery_through_open_relay.vp", 1, "e1");
	run_model("split_delivery_through_open_relay.vp", "e1");
}

#[test]
fn test_split_delivery_equivalence() {
	run_model("split_delivery_equivalence.vp", "e1");
	run_model_sessions("split_delivery_equivalence.vp", 1, "e1");
}

#[test]
fn test_split_delivery_equivalence_checked() {
	run_model("split_delivery_equivalence_checked.vp", "e1");
	run_model_sessions("split_delivery_equivalence_checked.vp", 1, "e1");
}

#[test]
fn test_split_delivery_equivalence_guarded() {
	run_model("split_delivery_equivalence_guarded.vp", "e1");
	run_model_sessions("split_delivery_equivalence_guarded.vp", 1, "e0");
}

#[test]
fn test_split_delivery_forgery() {
	run_model("split_delivery_forgery.vp", "a1");
	run_model_sessions("split_delivery_forgery.vp", 1, "a1");
}

#[test]
fn test_split_delivery_rewrap() {
	run_model("split_delivery_rewrap.vp", "c1c1");
	run_model_sessions("split_delivery_rewrap.vp", 1, "c1c1");
}

#[test]
fn test_closure_route_collision() {
	run_model("closure_route_collision.vp", "c1");
	run_model_sessions("closure_route_collision.vp", 1, "c1");
}

#[test]
fn test_closure_route_collision_sessions() {
	run_model("closure_route_collision_sessions.vp", "c1");
	run_model_sessions("closure_route_collision_sessions.vp", 1, "c0");
}

#[test]
fn scenario_resumed_disclosures_depend_on_reaching_the_event() {
	for name in [
		"scenario_resumed_precomputed_send.vp",
		"scenario_resumed_precomputed_leak.vp",
	] {
		let source = std::fs::read_to_string(format!("examples/test/{name}")).expect("read model");
		let assignment = "\tsealed = PKE_ENC(peerpk, master)\n";
		let check = "\t_ = SIGNVERIF(peerpk, nil, sig)?\n";
		let second_check = "\t_ = SIGNVERIF(bpk, nil, sig)?\n";
		for (case, variant, expected) in [
			(
				"assigned after the check",
				source.replace(
					&format!("{assignment}{check}"),
					&format!("{check}{assignment}"),
				),
				true,
			),
			(
				"guarded signature",
				source.replace("[bpk], sig", "[bpk], [sig]"),
				false,
			),
			(
				"passive attacker",
				source.replace("attacker[active]", "attacker[passive]"),
				false,
			),
			(
				"another halt before disclosure",
				source.replace(check, &format!("{check}{second_check}")),
				false,
			),
			(
				"another halt after disclosure",
				source.replace(
					"scenarios[",
					&format!("principal Alice[\n{second_check}]\n\nscenarios["),
				),
				true,
			),
		] {
			let model = crate::syntax::parser::parse_string(name, &variant).expect("parses");
			for sessions in [1, 2] {
				let results = crate::verify::analyze_sessions(&model, sessions)
					.expect("analyzes")
					.results_get();
				assert_eq!(results.len(), 1);
				assert_eq!(
					results[0].resolved, expected,
					"{name}: {case} at {sessions} sessions"
				);
			}
		}
	}
}

#[test]
fn test_scenario_pre_halt_oracle() {
	run_model("scenario_pre_halt_oracle.vp", "c1");
	run_model_sessions("scenario_pre_halt_oracle.vp", 1, "c1");
}

#[test]
fn test_scenario_honest_peer_only() {
	run_model("scenario_honest_peer_only.vp", "c0");
	run_model_sessions("scenario_honest_peer_only.vp", 1, "c0");
}

#[test]
fn a_halted_corrupt_peer_publishes_nothing_it_never_reached() {
	let (_, post) =
		crate::verify::verify("examples/test/scenario_post_halt_no_oracle.vp").expect("analyses");
	let (_, leaked) = crate::verify::verify("examples/test/scenario_post_halt_leak_no_oracle.vp")
		.expect("analyses");
	let (_, pre) =
		crate::verify::verify("examples/test/scenario_pre_halt_oracle.vp").expect("analyses");
	let (_, honest) =
		crate::verify::verify("examples/test/scenario_honest_peer_only.vp").expect("analyses");
	assert_eq!(honest, "c0");
	assert_eq!(pre, "c1");
	assert_eq!(
		post, "c0",
		"a corrupt-peer clone halted before it could seal or send `sealed@2`, so an 		 attack on `master` through that ciphertext is one no execution produces"
	);
	assert_eq!(
		leaked, "c0",
		"the same halt boundary has to hold for a `leaks` the clone never reached"
	);
	assert_ne!(
		post, pre,
		"suppressing the reachable ciphertext too would trade a false attack for a lost one"
	);
}

#[test]
fn a_value_computed_before_a_halt_but_sent_after_it_is_not_published() {
	let source = "attacker[passive]\nprincipal Bob[\nknows private ph_bsk\nph_bpk = PUBKEY(ph_bsk)\nph_sig = SIGN(ph_bsk, nil)\n]\nprincipal Mallory[\nknows private ph_msk\nph_mpk = PUBKEY(ph_msk)\nleaks ph_msk\n]\nprincipal Alice[\nknows public ph_peerpk\nknows private ph_master\n]\nBob -> Alice: [ph_bpk], [ph_sig]\nMallory -> Alice: [ph_mpk]\nprincipal Alice[\nph_sealed = PKE_ENC(ph_peerpk, ph_master)\n_ = SIGNVERIF(ph_peerpk, nil, ph_sig)?\n]\nAlice -> Bob: ph_sealed\nscenarios[\nAlice[ph_peerpk = ph_bpk]\nAlice[ph_peerpk = ph_mpk]\n]\nqueries[\nconfidentiality? ph_master\n]\n";
	let model = crate::syntax::parser::parse_string("precomputed-halt.vp", source).expect("parses");
	let result = crate::verify::analyze_sessions(&model, 1)
		.expect("analyzes")
		.results_get()
		.remove(0);
	assert!(!result.resolved);
}

#[test]
fn test_spore_nsl_pk() {
	run_model("spore_nsl_pk.vp", "c0a1a0");
	run_model_sessions("spore_nsl_pk.vp", 1, "c0a1a0");
}

#[test]
fn with_peer_instantiation_lowes_fix_changes_the_verdict() {
	let (_, ns) = crate::verify::verify("examples/test/spore_ns_pk.vp").expect("analyses");
	let (_, nsl) = crate::verify::verify("examples/test/spore_nsl_pk.vp").expect("analyses");
	assert_ne!(ns, nsl, "peer instantiation exists to tell these two apart");
	assert_eq!(ns, "c1a1a0");
	assert_eq!(nsl, "c0a1a0");
}

#[test]
fn test_spore_otway_rees() {
	run_model("spore_otway_rees.vp", "c0c1a1");
}

#[test]
fn test_spore_wmf() {
	run_model("spore_wmf.vp", "c1a1f1");
	run_model_sessions("spore_wmf.vp", 1, "c1a0f0");
}

#[test]
fn test_spore_yahalom() {
	run_model("spore_yahalom.vp", "c0c0c1");
}

fn run_model(model: &str, expected: &str) {
	run_model_at(&format!("examples/test/{}", model), model, expected);
}

fn run_model_at(path: &str, model: &str, expected: &str) {
	let (results, results_code) =
		crate::verify::verify(path).unwrap_or_else(|e| panic!("ERROR \u{25cf} {} ({})", model, e));
	assert_code(model, None, &results, &results_code, expected);
}

fn run_model_sessions_at(path: &str, model: &str, sessions: u8, expected: &str) {
	let (results, results_code) = crate::verify::verify_with_sessions(path, sessions)
		.unwrap_or_else(|e| panic!("ERROR \u{25cf} {} ({})", model, e));
	assert_code(model, Some(sessions), &results, &results_code, expected);
}

fn run_model_sessions(model: &str, sessions: u8, expected: &str) {
	let path = format!("examples/test/{}", model);
	let (results, results_code) = crate::verify::verify_with_sessions(&path, sessions)
		.unwrap_or_else(|e| panic!("ERROR \u{25cf} {} ({})", model, e));
	assert_code(model, Some(sessions), &results, &results_code, expected);
}

fn kind_name(letter: char) -> &'static str {
	match letter {
		'c' => "confidentiality",
		'a' => "authentication",
		'f' => "freshness",
		'u' => "unlinkability",
		'e' => "equivalence",
		_ => "unknown",
	}
}

fn code_pairs(code: &str) -> Vec<(char, char)> {
	code.chars()
		.collect::<Vec<char>>()
		.chunks(2)
		.filter(|pair| pair.len() == 2)
		.map(|pair| (pair[0], pair[1]))
		.collect()
}

fn assert_code(
	model: &str,
	sessions: Option<u8>,
	results: &[crate::verify::VerifyResult],
	got: &str,
	expected: &str,
) {
	if got == expected {
		return;
	}
	let at = match sessions {
		Some(n) => format!(" at {} session{}", n, if n == 1 { "" } else { "s" }),
		None => String::new(),
	};
	let mut out = format!(
		"FAIL \u{25cf} {}{} (expected {}, got {})\n",
		model, at, expected, got
	);
	let want = code_pairs(expected);
	let have = code_pairs(got);
	if want.len() != have.len() {
		out.push_str(&format!(
			"\n  the model answers {} quer{}, the expected code pins {}\n",
			have.len(),
			if have.len() == 1 { "y" } else { "ies" },
			want.len()
		));
	}
	for (i, answered) in have.iter().enumerate() {
		let Some(wanted) = want.get(i) else {
			break;
		};
		if wanted == answered {
			continue;
		}
		let query = results
			.get(i)
			.map(|r| format!("{}", r.query))
			.unwrap_or_else(|| "?".to_string());
		out.push_str(&format!("\n  query {}: {}\n", i, query));
		if wanted.0 != answered.0 {
			out.push_str(&format!(
				"    the code pins a {} query here, the model asks a {} query\n",
				kind_name(wanted.0),
				kind_name(answered.0)
			));
			continue;
		}
		if answered.1 == '1' {
			out.push_str("    pinned to hold, but an attack was found:\n");
			for line in results
				.get(i)
				.map(|r| r.summary.as_str())
				.unwrap_or_default()
				.lines()
				.filter(|line| !line.trim().is_empty())
			{
				out.push_str(&format!("    {}\n", line.trim()));
			}
		} else {
			out.push_str("    pinned to an attack, but the query held\n");
		}
	}
	panic!("{}", out);
}

fn run_model_err(model: &str, expected_substring: &str) {
	run_model_sessions_err(
		model,
		crate::protocol::sessions::DEFAULT_SESSIONS,
		expected_substring,
	);
}

fn run_model_sessions_err(model: &str, sessions: u8, expected_substring: &str) {
	let path = format!("examples/test/{}", model);
	match crate::verify::verify_with_sessions(&path, sessions) {
		Ok((_, code)) => panic!(
			"FAIL • {} at {} sessions (expected an error containing {:?}, got result code {})",
			model, sessions, expected_substring, code
		),
		Err(e) => {
			let text = format!("{}", e);
			assert!(
				text.contains(expected_substring),
				"FAIL • {} at {} sessions (expected an error containing {:?}, got: {})",
				model,
				sessions,
				expected_substring,
				text
			);
		}
	}
}

#[test]
fn test_cap_err_sign_weak() {
	run_model_err("cap_err_sign_weak.vp", "did you mean `SIGN[forgeable]`");
}
#[test]
fn test_cap_err_dh_kex_weak() {
	run_model_err("cap_err_dh_kex_weak.vp", "did you mean `PUBKEY[weak]`");
}
#[test]
fn test_cap_err_hash_forgeable() {
	run_model_err("cap_err_hash_forgeable.vp", "has no secret argument");
}
#[test]
fn test_err_unknown_qualifier() {
	run_model_err("err_unknown_qualifier.vp", "unknown qualifier `password`");
}
#[test]
fn test_err_unknown_primitive() {
	run_model_err("err_unknown_primitive.vp", "unknown primitive `PW_HASH`");
}
#[test]
fn test_cap_err_aead_malleable() {
	run_model_err(
		"cap_err_aead_malleable.vp",
		"did you mean `AEAD_ENC[forgeable]`",
	);
}
#[test]
fn test_err_nil_redeclared() {
	run_model_err(
		"err_nil_redeclared.vp",
		"`nil` is built in and cannot be declared",
	);
}
#[test]
fn test_err_nil_sent() {
	run_model_err("err_nil_sent.vp", "`nil` is built in and cannot be sent");
}
#[test]
fn test_err_no_principals() {
	run_model_err("err_no_principals.vp", "declares no principals");
}
#[test]
fn test_err_nested_check() {
	run_model_err(
		"err_nested_check.vp",
		"`AEAD_DEC` is checked with `?` inside another primitive",
	);
}
#[test]
fn test_err_used_before_declared() {
	run_model_err(
		"err_used_before_declared.vp",
		"`fgb` is used before it is declared",
	);
}
#[test]
fn test_err_nested_output() {
	run_model_err(
		"err_nested_output.vp",
		"`KEM_ENCAP` produces more than one output",
	);
}
#[test]
fn test_cap_err_core_primitive() {
	run_model_err("cap_err_core_primitive.vp", "no cryptographic guarantee");
}
#[test]
fn test_cap_err_phase_unreached() {
	run_model_err(
		"cap_err_phase_unreached.vp",
		"which the model never reaches",
	);
}

#[test]
fn test_cap_reach_notice() {
	run_model("cap_reach_notice.vp", "a1");
}
#[test]
fn test_cap_reach_secret() {
	run_model("cap_reach_secret.vp", "a1");
}
#[test]
fn test_cap_weak_pubkey_dh() {
	run_model("cap_weak_pubkey_dh.vp", "c1");
}
#[test]
fn test_cap_malleable_absent() {
	run_model("cap_malleable_absent.vp", "a1");
}
#[test]
fn test_cap_weak_kem_resolved() {
	run_model("cap_weak_kem_resolved.vp", "c1c1");
}
#[test]
fn test_cap_weak_phase_delayed() {
	run_model("cap_weak_phase_delayed.vp", "c0c1");
}

#[test]
fn test_cap_forgeable_aead() {
	run_model("cap_forgeable_aead.vp", "c0a1");
}
#[test]
fn test_cap_weak_on_reduced_argument() {
	run_model("cap_weak_on_reduced_argument.vp", "c1c1");
	run_model_sessions("cap_weak_on_reduced_argument.vp", 1, "c1c1");
}

#[test]
fn test_cap_annotations_survive_nested_and_cached_reductions() {
	for (name, cap, expected) in [
		("cap_weak_nested_reduction.vp", "weak", "c1c0"),
		("cap_weak_cached_reduction.vp", "weak", "c1c0"),
		("cap_forgeable_nested_reduction.vp", "forgeable", "c1c0c0"),
		("cap_malleable_nested_reduction.vp", "malleable", "c1c0c0"),
	] {
		let source = std::fs::read_to_string(format!("examples/test/{name}")).unwrap();
		for sessions in [1, 2] {
			run_model_sessions(name, sessions, expected);
			for attacker in ["passive", "active"] {
				for enabled in [true, false] {
					let mut variant =
						source.replace("attacker[passive]", &format!("attacker[{attacker}]"));
					if !enabled {
						variant = variant.replace(&format!("[{cap}]"), "");
					}
					let model = crate::syntax::parser::parse_string(name, &variant).unwrap();
					let results = crate::verify::analyze_sessions(&model, sessions)
						.unwrap()
						.results_get();
					assert_eq!(
						crate::verify::VerifyResult::results_code(&results),
						if enabled {
							expected.to_string()
						} else {
							expected.replace('1', "0")
						},
						"{name}: sessions={sessions}, attacker={attacker}, enabled={enabled}",
					);
				}
			}
		}
	}
}
#[test]
fn test_cap_forgeable_on_reduced_key() {
	run_model("cap_forgeable_on_reduced_key.vp", "a1");
	run_model_sessions("cap_forgeable_on_reduced_key.vp", 1, "a1");
}

#[test]
fn test_cap_err_malleable_unsupported() {
	run_model_err(
		"cap_err_malleable_unsupported.vp",
		"HASH does not support the `malleable` parameter",
	);
}

#[test]
fn test_cap_multi_annotation() {
	run_model("cap_multi_annotation.vp", "c1c1");
}
#[test]
fn test_cap_noop_annotated() {
	run_model("cap_noop_annotated.vp", "c0a1");
	run_model_sessions("cap_noop_annotated.vp", 1, "c0a0");
}
#[test]
fn test_epassport_remote_aa_nfc_visibility() {
	for (model, codes) in [
		("remote_aa.vp", ["a1", "a1"]),
		("remote_aa_bound.vp", ["a0", "a0"]),
		("remote_aa_private_nfc.vp", ["a1", "a1"]),
		("remote_aa_bound_private_nfc.vp", ["a0", "a0"]),
	] {
		let path = format!("examples/epassport/{model}");
		for (sessions, expected) in [(1, codes[0]), (2, codes[1])] {
			let (results, code) = crate::verify::verify_with_sessions(&path, sessions)
				.unwrap_or_else(|e| panic!("{model} at {sessions} sessions: {e}"));
			assert_code(model, Some(sessions), &results, &code, expected);
			let derives = |prefix: &str, detail: &str| {
				results[0].steps.iter().any(|step| {
					step.kind == crate::verify::StepKind::Derive
						&& step.text.starts_with(prefix)
						&& step.text.contains(detail)
				})
			};
			if model == "remote_aa_private_nfc.vp" {
				assert!(
					derives("Attacker opens resp@2", "obtaining aasig"),
					"{model} at {sessions} sessions: expected the documented witness to obtain \
					 the signature from the phone's Internet response: {}",
					results[0].summary
				);
			}
		}
	}
}

#[test]
fn test_cen() {
	run_model_at("examples/contact-tracing/cen.vp", "cen.vp", "c0c1c0");
}
#[test]
fn test_firefox_sync() {
	run_model_sessions_at(
		"examples/transport-layer/firefox-sync.vp",
		"firefox-sync.vp",
		1,
		"c0a1",
	);
	run_model_at(
		"examples/transport-layer/firefox-sync.vp",
		"firefox-sync.vp",
		"c0a1",
	);
}
#[test]
fn test_hpke_base() {
	run_model_at("examples/hpke/hpke_base.vp", "hpke_base.vp", "c0a1");
}
#[test]
fn test_hpke_auth() {
	run_model_at("examples/hpke/hpke_auth.vp", "hpke_auth.vp", "c0a1");
	run_model_sessions_at("examples/hpke/hpke_auth.vp", "hpke_auth.vp", 1, "c0a0");
}
#[test]
fn test_hpke_auth_kci() {
	run_model_at("examples/hpke/hpke_auth_kci.vp", "hpke_auth_kci.vp", "c1a1");
}
#[test]
fn test_hpke_auth_kci_signed() {
	run_model_at(
		"examples/hpke/hpke_auth_kci_signed.vp",
		"hpke_auth_kci_signed.vp",
		"c1a1",
	);
	run_model_sessions_at(
		"examples/hpke/hpke_auth_kci_signed.vp",
		"hpke_auth_kci_signed.vp",
		1,
		"c1a0",
	);
}
#[test]
fn test_hpke_psk_pq() {
	run_model_at("examples/hpke/hpke_psk_pq.vp", "hpke_psk_pq.vp", "c1c0");
}
#[test]
fn test_userbase() {
	run_model_at("examples/messaging/userbase.vp", "userbase.vp", "c0c0a1a1");
	run_model_sessions_at(
		"examples/messaging/userbase.vp",
		"userbase.vp",
		1,
		"c0c0a1a1",
	);
}
#[test]
fn test_signal() {
	run_model_at("examples/messaging/signal.vp", "signal.vp", "c0a0c0a0c0a0");
}
#[test]
fn test_cap_forgeable_still_binds_its_key() {
	run_model("cap_forgeable_still_binds_its_key.vp", "a1");
	run_model_sessions("cap_forgeable_still_binds_its_key.vp", 1, "a1");
}

#[test]
fn test_cap_forgeable_other_message() {
	run_model("cap_forgeable_other_message.vp", "c1");
	run_model_sessions("cap_forgeable_other_message.vp", 1, "c1");
	run_model("cap_forgeable_other_key_holds.vp", "c0");
	run_model_sessions("cap_forgeable_other_key_holds.vp", 1, "c0");
}

#[test]
fn test_solver_constructible_reduct() {
	run_model("solver_constructible_reduct.vp", "c1");
	run_model_sessions("solver_constructible_reduct.vp", 1, "c1");
	run_model("solver_constructible_reduct_guarded.vp", "c0");
	run_model_sessions("solver_constructible_reduct_guarded.vp", 1, "c0");
}
#[test]
fn test_simplex_xrcp() {
	run_model_at(
		"examples/messaging/simplex_xrcp.vp",
		"simplex_xrcp.vp",
		"c0a0a0",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_xrcp.vp",
		"simplex_xrcp.vp",
		1,
		"c0a0a0",
	);
}
#[test]
fn test_simplex_smp() {
	run_model_at(
		"examples/messaging/simplex_smp.vp",
		"simplex_smp.vp",
		"c0a0a1f0",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_smp.vp",
		"simplex_smp.vp",
		1,
		"c0a0a1f0",
	);
}
#[test]
fn test_simplex_pqdr() {
	run_model_at(
		"examples/messaging/simplex_pqdr.vp",
		"simplex_pqdr.vp",
		"c1c0c0a0a0a0e0",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_pqdr.vp",
		"simplex_pqdr.vp",
		1,
		"c1c0c0a0a0a0e0",
	);
}
#[test]
fn test_simplex_ratchet_sync() {
	run_model_at(
		"examples/messaging/simplex_ratchet_sync.vp",
		"simplex_ratchet_sync.vp",
		"c0c0c1a1",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_ratchet_sync.vp",
		"simplex_ratchet_sync.vp",
		1,
		"c0c0c1a1",
	);
}
#[test]
fn test_simplex_shortlink() {
	run_model_at(
		"examples/messaging/simplex_shortlink.vp",
		"simplex_shortlink.vp",
		"a1e0e1",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_shortlink.vp",
		"simplex_shortlink.vp",
		1,
		"a1e0e1",
	);
}
#[test]
fn test_simplex_proxy() {
	run_model_at(
		"examples/messaging/simplex_proxy.vp",
		"simplex_proxy.vp",
		"c0a1a1",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_proxy.vp",
		"simplex_proxy.vp",
		1,
		"c0a1a1",
	);
}
#[test]
fn test_simplex_xftp() {
	run_model_at(
		"examples/messaging/simplex_xftp.vp",
		"simplex_xftp.vp",
		"c0a1e0",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_xftp.vp",
		"simplex_xftp.vp",
		1,
		"c0a1e0",
	);
}
#[test]
fn test_simplex_ntf() {
	run_model_at(
		"examples/messaging/simplex_ntf.vp",
		"simplex_ntf.vp",
		"c0c0a1",
	);
	run_model_sessions_at(
		"examples/messaging/simplex_ntf.vp",
		"simplex_ntf.vp",
		1,
		"c0c0a1",
	);
}
#[test]
fn test_scuttlebutt() {
	run_model_at(
		"examples/messaging/scuttlebutt.vp",
		"scuttlebutt.vp",
		"c1c0c1c0a1a1a1a1a1e1",
	);
	run_model_sessions_at(
		"examples/messaging/scuttlebutt.vp",
		"scuttlebutt.vp",
		1,
		"c1c0c1c0a1a1a1a1a1e1",
	);
}

#[test]
fn test_junglegym_hybrid_pq() {
	run_model("junglegym_hybrid_pq.vp", "c1c1c1a0a1f0f1e1e1");
}
#[test]
fn test_junglegym_phase_cascade() {
	run_model(
		"junglegym_phase_cascade.vp",
		"c1c1c0c1a0a0a0a0a1a1a0f0f1e0e0u1",
	);
}
#[test]
fn test_junglegym_deep_ratchet() {
	run_model(
		"junglegym_deep_ratchet.vp",
		"c0c0c0c0c0a0a0a0a0f0f1e1e1e0u0u0",
	);
}

#[test]
fn test_challengeresponse() {
	run_model("challengeresponse.vp", "a0a1");
}
#[test]
fn test_ephemerals_sign() {
	run_model("ephemerals_sign.vp", "c1a1");
}
#[test]
fn test_hmac_ok() {
	run_model("hmac_ok.vp", "c0a1");
}
#[test]
fn test_session_nonce_cross_one_session() {
	// One session: the only forgery route replays Bob's honest m1, so
	// authentication holds. This is the pre-sessions behavior, kept.
	run_model_sessions("session_nonce_cross.vp", 1, "a0");
}
#[test]
fn test_session_nonce_cross_two_sessions() {
	run_model_sessions("session_nonce_cross.vp", 2, "a0");
}
#[test]
fn test_incompatible_histories() {
	run_model_sessions("incompatible_histories.vp", 1, "a0");
	run_model_sessions("incompatible_histories.vp", 2, "a0");
}
#[test]
fn test_history_kem_reply_under_secret() {
	run_model_sessions("history_kem_reply_under_secret.vp", 1, "c0");
	run_model_sessions("history_kem_reply_under_secret.vp", 2, "c0");
}
#[test]
fn test_history_dh_reply_under_secret() {
	run_model_sessions("history_dh_reply_under_secret.vp", 1, "c1c0");
	run_model_sessions("history_dh_reply_under_secret.vp", 2, "c1c0");
}
#[test]
fn test_incompatible_histories_mitm() {
	run_model_sessions("incompatible_histories_mitm.vp", 1, "c1a1");
	run_model_sessions("incompatible_histories_mitm.vp", 2, "c1a1");
}
#[test]
fn test_atemporal_forward_value() {
	run_model_sessions("atemporal_forward_value.vp", 1, "a0");
	run_model_sessions("atemporal_forward_value.vp", 2, "a0");
}
#[test]
fn test_session_peer_run_matches_one_session() {
	run_model_sessions("session_peer_run_matches.vp", 1, "a0");
}
#[test]
fn test_session_peer_run_matches_two_sessions() {
	run_model_sessions("session_peer_run_matches.vp", 2, "a0");
}
#[test]
fn test_session_replay_breaks_injectivity_one_session() {
	run_model_sessions("session_replay_breaks_injectivity.vp", 1, "a0");
}
#[test]
fn test_session_replay_breaks_injectivity_two_sessions() {
	run_model_sessions("session_replay_breaks_injectivity.vp", 2, "a1");
}
#[test]
fn test_session_concat_bomb_cross_feed() {
	run_model_sessions("concat_bomb_equiv.vp", 2, "e1e1e1e1e1f0");
}
#[test]
fn test_session_hmac_ok_stable_two_sessions() {
	run_model_sessions("hmac_ok.vp", 2, "c0a1");
}
#[test]
fn test_session_pke_stable_two_sessions() {
	run_model_sessions("pke.vp", 2, "c0a0");
}
#[test]
fn test_session_shamir_no_phantom_shares_one_session() {
	run_model_sessions("session_shamir_no_phantom_shares.vp", 1, "c0");
}
#[test]
fn test_session_shamir_no_phantom_shares() {
	run_model("session_shamir_no_phantom_shares.vp", "c0");
}
#[test]
fn test_session_mac_replay_breaks_injectivity_one_session() {
	run_model_sessions("session_mac_replay_breaks_injectivity.vp", 1, "a0");
}
#[test]
fn test_session_mac_replay_breaks_injectivity() {
	run_model("session_mac_replay_breaks_injectivity.vp", "a1");
}
#[test]
fn test_session_forward_secrecy_one_session() {
	run_model_sessions("session_forward_secrecy.vp", 1, "c0");
}
#[test]
fn test_session_forward_secrecy() {
	run_model("session_forward_secrecy.vp", "c0");
}
#[test]
fn test_session_freshness_stable_one_session() {
	run_model_sessions("session_freshness_stable.vp", 1, "f0f1");
}
#[test]
fn test_session_freshness_stable() {
	run_model("session_freshness_stable.vp", "f0f1");
}
#[test]
fn test_session_signed_challenge_one_session() {
	run_model_sessions("session_signed_challenge.vp", 1, "a0");
}
#[test]
fn test_session_signed_challenge() {
	run_model("session_signed_challenge.vp", "a0");
}
#[test]
fn test_session_kem_cross_decap_one_session() {
	run_model_sessions("session_kem_cross_decap.vp", 1, "c0e0");
}
#[test]
fn test_session_kem_cross_decap() {
	run_model("session_kem_cross_decap.vp", "c0e1");
}
#[test]
fn test_session_unguarded_mitm_one_session() {
	run_model_sessions("session_unguarded_mitm.vp", 1, "c1");
}
#[test]
fn test_session_unguarded_mitm() {
	run_model("session_unguarded_mitm.vp", "c1");
}
#[test]
fn test_session_three_sessions_one_session() {
	run_model_sessions("session_three_sessions.vp", 1, "c0");
}
#[test]
fn test_session_three_sessions() {
	run_model("session_three_sessions.vp", "c0");
}
#[test]
fn test_session_three_sessions_three() {
	run_model_sessions("session_three_sessions.vp", 3, "c0");
}
#[test]
fn test_foreign_halt_no_oracle_one_session() {
	run_model_sessions("foreign_halt_no_oracle.vp", 1, "a0");
}
#[test]
fn test_foreign_halt_no_oracle() {
	run_model("foreign_halt_no_oracle.vp", "a1");
}
#[test]
fn test_equivalence_halt_at_slot_one_session() {
	run_model_sessions("equivalence_halt_at_slot.vp", 1, "e0");
}
#[test]
fn test_equivalence_halt_at_slot() {
	run_model("equivalence_halt_at_slot.vp", "e1");
}
#[test]
fn test_hmac_unchecked_assert() {
	run_model("hmac_unchecked_assert.vp", "c0a1");
}
#[test]
fn test_hmac_unguarded_alice() {
	run_model("hmac_unguarded_alice.vp", "c0a1");
}
#[test]
fn test_hmac_unguarded_bob() {
	run_model("hmac_unguarded_bob.vp", "c1a1");
}
#[test]
fn test_concat_split_replay() {
	run_model("concat_split_replay.vp", "a0");
}
#[test]
fn test_wire_projection_replay() {
	run_model("wire_projection_replay.vp", "a1");
}
#[test]
fn test_forged_flight_mitm() {
	run_model("forged_flight_mitm.vp", "a1");
}
#[test]
fn test_unpinned_cert_flight() {
	run_model("unpinned_cert_flight.vp", "c1");
}
#[test]
fn test_unpinned_cert_flight_one_session() {
	run_model_sessions("unpinned_cert_flight.vp", 1, "c1");
}
#[test]
fn test_pinned_cert_flight() {
	run_model("pinned_cert_flight.vp", "c0");
}
#[test]
fn test_pinned_cert_flight_one_session() {
	run_model_sessions("pinned_cert_flight.vp", 1, "c0");
}
#[test]
fn test_aead_replay_not_forgery() {
	run_model("aead_replay_not_forgery.vp", "a1c0");
}
#[test]
fn test_ringsign_ring_collapse() {
	run_model("ringsign_ring_collapse.vp", "a0");
}
#[test]
fn test_ringsign_ring_permutation() {
	run_model("ringsign_ring_permutation.vp", "a1");
	run_model_sessions("ringsign_ring_permutation.vp", 1, "a1");
}
#[test]
fn test_unlink_kem_needs_the_private_key() {
	run_model("unlink_kem_needs_the_private_key.vp", "u0c0");
}
#[test]
fn test_unlink_kem_leaked_private_key() {
	run_model("unlink_kem_leaked_private_key.vp", "u1c1");
}
#[test]
fn test_bypass_needs_the_whole_check() {
	run_model("bypass_needs_the_whole_check.vp", "a1");
}
#[test]
fn test_bypass_needs_the_whole_check_ad_leaked() {
	run_model("bypass_needs_the_whole_check_ad_leaked.vp", "a1");
}
#[test]
fn test_bypass_needs_the_signed_message() {
	run_model("bypass_needs_the_signed_message.vp", "a0");
}
#[test]
fn test_scenario_order_is_not_a_verdict() {
	run_model("scenario_order_is_not_a_verdict.vp", "c0a1");
}
#[test]
fn test_bypass_needs_the_signed_message_public() {
	run_model("bypass_needs_the_signed_message_public.vp", "a0");
	run_model_sessions("bypass_needs_the_signed_message_public.vp", 1, "a0");
}

#[test]
fn test_bypass_needs_the_signed_message_wire() {
	run_model("bypass_needs_the_signed_message_wire.vp", "a1");
	run_model_sessions("bypass_needs_the_signed_message_wire.vp", 1, "a1");
}

#[test]
fn test_history_own_later_emission() {
	run_model("history_own_later_emission.vp", "a1");
	run_model_sessions("history_own_later_emission.vp", 1, "a1");
}

#[test]
fn test_history_own_later_emission_split() {
	for sessions in [1, 2] {
		run_model_sessions("history_own_later_emission_split.vp", sessions, "a1");
	}
}

#[test]
fn test_history_own_later_emission_directional() {
	run_model("history_own_later_emission_directional.vp", "a0");
	run_model_sessions("history_own_later_emission_directional.vp", 1, "a0");
}

#[test]
fn test_session_key_divergence_late_confirmation() {
	run_model_sessions("session_key_divergence_late_confirmation.vp", 1, "e0");
	run_model("session_key_divergence_late_confirmation.vp", "e1");
}

#[test]
fn test_session_key_divergence_guarded() {
	run_model_sessions("session_key_divergence_guarded.vp", 1, "e0");
	run_model("session_key_divergence_guarded.vp", "e0");
}

#[test]
fn test_session_key_divergence_bundled() {
	run_model_sessions("session_key_divergence_bundled.vp", 1, "e0");
	run_model("session_key_divergence_bundled.vp", "e1");
}

#[test]
fn test_session_key_divergence_bundled_guarded() {
	run_model_sessions("session_key_divergence_bundled_guarded.vp", 1, "e0");
	run_model("session_key_divergence_bundled_guarded.vp", "e0");
}

#[test]
fn test_history_own_early_emission() {
	run_model("history_own_early_emission.vp", "a1");
	run_model_sessions("history_own_early_emission.vp", 1, "a1");
}
#[test]
fn test_scenario_peer_compromised_later() {
	run_model("scenario_peer_compromised_later.vp", "c1");
}
#[test]
fn test_scenario_peer_compromised_throughout() {
	run_model("scenario_peer_compromised_throughout.vp", "c0");
}
#[test]
fn test_equivalence_names_the_projection() {
	run_model("equivalence_names_the_projection.vp", "e1");
}
#[test]
fn test_cap_forgeable_names_its_assumption() {
	run_model("cap_forgeable_names_its_assumption.vp", "a1");
}
#[test]
fn test_cap_forgeable_names_its_assumption_absent() {
	run_model_sessions("cap_forgeable_names_its_assumption_absent.vp", 1, "a0");
	run_model("cap_forgeable_names_its_assumption_absent.vp", "a1");
}
#[test]
fn test_deep_nesting_reconstruct() {
	run_model("deep_nesting_reconstruct.vp", "c1");
}
#[test]
fn test_dh_exponent_not_dropped() {
	run_model("dh_exponent_not_dropped.vp", "c0c0");
}
#[test]
fn test_ok() {
	run_model("ok.vp", "c0a1a1");
}
#[test]
fn test_pke() {
	run_model("pke.vp", "c0a0");
}
#[test]
fn test_pke_unguarded_alice() {
	run_model("pke_unguarded_alice.vp", "c0a1");
}
#[test]
fn test_pke_unguarded_bob() {
	run_model("pke_unguarded_bob.vp", "c1a0");
}
#[test]
fn test_assert_junglegym() {
	run_model("assert_junglegym.vp", "c0");
}
#[test]
fn test_shamir() {
	run_model("shamir.vp", "c1");
}
#[test]
fn test_subkey() {
	run_model("subkey.vp", "c1");
}
#[test]
fn test_subkey_hash() {
	run_model("subkey_hash.vp", "c1");
}
#[test]
fn test_subkey_hkdf() {
	run_model("subkey_hkdf.vp", "c1");
}
#[test]
fn test_trivial() {
	run_model("trivial.vp", "c1a1");
}
#[test]
fn test_unchecked_aead() {
	run_model("unchecked_aead.vp", "c0a1a1");
}
#[test]
fn test_unguarded_alice() {
	run_model("unguarded_alice.vp", "c0a1a1");
}
#[test]
fn test_unguarded_bob() {
	run_model("unguarded_bob.vp", "c1a1a1e1");
}
#[test]
fn test_signal_small_nophase() {
	run_model("signal_small_nophase.vp", "c1a1");
}
#[test]
fn test_signal_small_unguarded() {
	run_model("signal_small_unguarded.vp", "c1a1");
}
#[test]
fn test_signal_small_unguarded_alice() {
	run_model("signal_small_unguarded_alice.vp", "c0a1");
}
#[test]
fn test_signal_small_unguarded_bob() {
	run_model("signal_small_unguarded_bob.vp", "c1a1");
}
#[test]
fn test_signal_small_leaks() {
	run_model("signal_small_leaks.vp", "c1a1");
	run_model_sessions("signal_small_leaks.vp", 1, "c0a1");
}
#[test]
fn test_signal_small_leaks_alice() {
	run_model("signal_small_leaks_alice.vp", "c0a1");
}
#[test]
fn test_signal_small_leaks_bob() {
	run_model("signal_small_leaks_bob.vp", "c1a1");
	run_model_sessions("signal_small_leaks_bob.vp", 1, "c0a1");
}
#[test]
fn test_auth_with_signing() {
	run_model("auth_with_signing.vp", "c1a1a1");
}
#[test]
fn test_auth_with_signing_false_attack() {
	run_model("auth_with_signing_false-attack.vp", "c0a1a1");
}
#[test]
fn test_halted_principal_false_attack() {
	run_model("halted_principal_false-attack.vp", "c0");
}
#[test]
fn test_later_value_fed_back() {
	run_model("later_value_fed_back.vp", "a0");
}
#[test]
fn test_dh_nested_rejected() {
	run_model_err(
		"dh_nested_rejected.vp",
		"`PUBKEY` cannot take `DH_KEX` as its first argument",
	);
}
#[test]
fn test_dh_two_public_keys() {
	run_model("dh_two_public_keys.vp", "c0c0");
}
#[test]
fn test_decompose_is_not_construct() {
	run_model("decompose_is_not_construct.vp", "c0c0c0");
}
#[test]
fn test_hmac_verif() {
	run_model("hmac_verif.vp", "a1a1");
}
#[test]
fn test_sign_ciphertext() {
	run_model("sign_ciphertext.vp", "c0a1");
}
#[test]
fn test_signature() {
	run_model("signature.vp", "c0a1a1");
}
#[test]
fn test_precondition() {
	run_model("precondition.vp", "a1");
	run_model_sessions("precondition.vp", 1, "a1");
}
#[test]
fn test_precondition_accepted_key() {
	run_model("precondition_accepted_key.vp", "c1c0c0");
	run_model_sessions("precondition_accepted_key.vp", 1, "c1c0c0");
}
#[test]
fn test_precondition_freshness_halt() {
	run_model("precondition_freshness_halt.vp", "f1f1");
	run_model_sessions("precondition_freshness_halt.vp", 1, "f1f0");
}
#[test]
fn test_precondition_equivalence_accepted() {
	run_model("precondition_equivalence_accepted.vp", "e1e1");
	run_model_sessions("precondition_equivalence_accepted.vp", 1, "e1e0");
}
#[test]
fn test_precondition_unlink_halt() {
	run_model("precondition_unlink_halt.vp", "u1u0");
	run_model_sessions("precondition_unlink_halt.vp", 1, "u1u0");
}
#[test]
fn test_precondition_foreign_halt() {
	run_model("precondition_foreign_halt.vp", "c1c0c1c0");
	run_model_sessions("precondition_foreign_halt.vp", 1, "c1c0c1c0");
}
#[test]
fn test_precondition_two_recipients() {
	run_model("precondition_two_recipients.vp", "a1a1a0");
	run_model_sessions("precondition_two_recipients.vp", 1, "a0a0a0");
}
#[test]
fn test_precondition_later_phase() {
	run_model("precondition_later_phase.vp", "c1c1");
	run_model_sessions("precondition_later_phase.vp", 1, "c1c1");
}
#[test]
fn test_precondition_scenarios_ns_pk() {
	run_model("precondition_scenarios_ns_pk.vp", "a1a1a0");
	run_model_sessions("precondition_scenarios_ns_pk.vp", 1, "a1a1a0");
}
#[test]
fn test_err_precondition_self() {
	run_model_err(
		"err_precondition_self.vp",
		"Alice both sends and receives this message",
	);
}
#[test]
fn test_err_precondition_unknown_constant() {
	run_model_err(
		"err_precondition_unknown_constant.vp",
		"unknown constant `nosuch`",
	);
}
#[test]
fn test_err_precondition_unknown_option() {
	run_model_err(
		"err_precondition_unknown_option.vp",
		"unknown query option `postcondition`",
	);
}
#[test]
fn test_err_precondition_two_constants() {
	run_model_err("err_precondition_two_constants.vp", "expected `]`");
}
#[test]
fn a_gated_query_reports_every_precondition_exactly_when_it_fails() {
	let mut checked = 0;
	for (name, path) in swept_models() {
		let source = std::fs::read_to_string(&path).expect("read model");
		if !source.contains("precondition[") {
			continue;
		}
		let Ok((results, _)) = crate::verify::verify_with_sessions(&path, 2) else {
			continue;
		};
		for result in results {
			if result.resolved {
				assert_eq!(
					result.options.len(),
					result.query.options.len(),
					"{name}: a contradicted query reports each precondition it was restricted by"
				);
				for option in &result.options {
					assert!(
						option.summary.contains("still sends"),
						"{name}: unexpected precondition line {:?}",
						option.summary
					);
				}
			} else {
				assert!(
					result.options.is_empty(),
					"{name}: a query that holds has no precondition to report"
				);
			}
			checked += 1;
		}
	}
	assert!(
		checked >= 30,
		"only {checked} queries in models carrying a precondition were checked"
	);
}
#[test]
fn test_err_precondition_never_sent() {
	run_model_err(
		"err_precondition_never_sent.vp",
		"Alice never sends `e` to Carol",
	);
}
#[test]
fn test_err_precondition_undeclared_principal() {
	run_model_err(
		"err_precondition_undeclared_principal.vp",
		"`Dave` is never declared as a principal",
	);
}
#[test]
fn test_e_collection_key() {
	run_model("e_collection_key.vp", "c0a1");
}
#[test]
fn test_ringsign() {
	run_model("ringsign.vp", "a0");
}
#[test]
fn test_ringsign_substitute() {
	run_model("ringsign_substitute.vp", "a1a0a1a1");
}
#[test]
fn test_ringsign_unguarded() {
	run_model("ringsign_unguarded.vp", "a1");
}
#[test]
fn test_saltchannel() {
	run_model("saltchannel.vp", "c1");
}
#[test]
fn test_concat2() {
	run_model("concat2.vp", "c0");
}
#[test]
fn test_freshness() {
	run_model("freshness.vp", "f1f0");
}
#[test]
fn test_unlinkability() {
	run_model("unlinkability.vp", "u0u1u1");
}
#[test]
fn test_unlink_active_links() {
	run_model("unlink_active_links.vp", "u1");
}
#[test]
fn test_unlink_passive_holds() {
	run_model("unlink_passive_holds.vp", "u0");
}
#[test]
fn test_unlink_identical_values() {
	run_model("unlink_identical_values.vp", "u1");
}
#[test]
fn test_unlink_opened_content() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_opened_fresh_content.vp", sessions, "u0");
		run_model_sessions("unlink_opened_known_content.vp", sessions, "u1");
		run_model_sessions("unlink_opened_content_leaked_before.vp", sessions, "u1");
		run_model_sessions("unlink_opened_content_leaked_after.vp", sessions, "u1");
	}
}
#[test]
fn test_unlink_both_values_known() {
	run_model("unlink_both_values_known.vp", "u0");
}
#[test]
fn test_unlink_chain_forward() {
	run_model("unlink_chain_forward.vp", "u0");
}
#[test]
fn test_unlink_hash_chain_direct() {
	run_model("unlink_hash_chain_direct.vp", "u1");
	run_model_sessions("unlink_hash_chain_direct.vp", 1, "u1");
}

#[test]
fn test_unlink_unblind_hashed_signatures() {
	run_model("unlink_unblind_hashed_signatures.vp", "u1");
	run_model_sessions("unlink_unblind_hashed_signatures.vp", 1, "u1");
}

#[test]
fn test_unlink_unblind_hashed_distinct_keys() {
	run_model("unlink_unblind_hashed_distinct_keys.vp", "u0");
	run_model_sessions("unlink_unblind_hashed_distinct_keys.vp", 1, "u0");
}

#[test]
fn test_unlink_unblind_hashed_hidden_factors() {
	run_model("unlink_unblind_hashed_hidden_factors.vp", "u0");
	run_model_sessions("unlink_unblind_hashed_hidden_factors.vp", 1, "u0");
}
#[test]
fn test_unlink_signature_in_tuple() {
	run_model("unlink_signature_in_tuple.vp", "u1u1");
	run_model_sessions("unlink_signature_in_tuple.vp", 1, "u1u1");
}
#[test]
fn test_unlink_shares_recomposed_secret() {
	run_model("unlink_shares_recomposed_secret.vp", "c1u0");
	run_model_sessions("unlink_shares_recomposed_secret.vp", 1, "c1u0");
}
#[test]
fn test_unlink_no_shared_ancestor() {
	run_model("unlink_no_shared_ancestor.vp", "u0");
}
#[test]
fn test_unlink_never_sent() {
	run_model("unlink_never_sent.vp", "u0");
}
#[test]
fn test_unlink_sealed() {
	run_model("unlink_sealed.vp", "u0");
}
#[test]
fn test_unlink_nonfresh_public() {
	run_model("unlink_nonfresh_public.vp", "u0");
}
#[test]
fn test_unlink_carried_in_ciphertext() {
	run_model("unlink_carried_in_ciphertext.vp", "u1u0");
}
#[test]
fn test_unlink_reassembled_chunks() {
	run_model("unlink_reassembled_chunks.vp", "c1u1u1");
}
#[test]
fn test_unlink_reassembled_chunks_one_session() {
	run_model_sessions("unlink_reassembled_chunks.vp", 1, "c1u1u1");
}
#[test]
fn test_unlink_reassembled_by_recipient() {
	run_model("unlink_reassembled_by_recipient.vp", "u1");
}
#[test]
fn test_unlink_reassembled_control_sent() {
	run_model("unlink_reassembled_control_sent.vp", "c1u1u1");
}

#[test]
fn test_unlink_signature_recognized() {
	run_model("unlink_signature_recognized.vp", "c1c0u1u0");
}

#[test]
fn test_unlink_ringsign() {
	run_model("unlink_ringsign.vp", "u0");
}
#[test]
fn test_unlink_aead_probe() {
	run_model("unlink_aead_probe.vp", "u1");
}
#[test]
fn test_unlink_blind_signature() {
	run_model("unlink_blind_signature.vp", "u0");
}
#[test]
fn test_unlink_split_concat() {
	run_model("unlink_split_concat.vp", "u1");
}
#[test]
fn test_unlink_kem_leak() {
	run_model("unlink_kem_leak.vp", "u1");
}
#[test]
fn test_unlink_phase_compromise() {
	run_model("unlink_phase_compromise.vp", "u1");
}
#[test]
fn test_unlink_phase_holds() {
	run_model("unlink_phase_holds.vp", "u0");
}
#[test]
fn test_unlink_injected_equality() {
	run_model("unlink_injected_equality.vp", "u0");
}
#[test]
fn test_dp3t_root_leaked() {
	run_model("dp3t_root_leaked.vp", "c1a1u1");
}
#[test]
fn test_lc_dp_3t() {
	run_model_at(
		"examples/contact-tracing/lc-dp-3t.vp",
		"lc-dp-3t.vp",
		"c0a1u0",
	);
}
#[test]
fn test_needham_schroeder_symmetric() {
	run_model_at(
		"examples/transport-layer/needham-schroeder.vp",
		"needham-schroeder.vp",
		"c1c1a1a1a1",
	);
}
#[test]
fn test_replay_pump_reflection() {
	run_model("replay_pump_reflection.vp", "c0a1");
	run_model_sessions("replay_pump_reflection.vp", 1, "c0a0");
}
#[test]
fn test_fullresolution() {
	run_model("fullresolution.vp", "c1c1c1c1c0");
}
#[test]
fn test_ql() {
	run_model("ql.vp", "c0");
}
#[test]
fn test_escore_old() {
	run_model("escore_old.vp", "c1c1");
}
#[test]
fn test_test1() {
	run_model("test1.vp", "c1c1c1a1a1a1");
}
#[test]
fn test_test2() {
	run_model("test2.vp", "c0c0c0a0a1a1");
}
#[test]
fn test_test3() {
	run_model("test3.vp", "c1c1c1a1a1a1");
}
#[test]
fn test_test4() {
	run_model("test4.vp", "c0c0c0a0a1a1e0");
}
#[test]
fn test_test5() {
	run_model("test5.vp", "c1c1c1a1a1a1");
}
#[test]
fn test_ffgg() {
	run_model("ffgg.vp", "c1");
}
#[test]
fn test_exa() {
	run_model("exa.vp", "c1");
}
#[test]
fn test_exa2() {
	run_model("exa2.vp", "c1");
}
#[test]
fn test_fakeauth() {
	run_model_sessions("fakeauth.vp", 1, "a1");
	run_model("fakeauth.vp", "a1");
}
#[test]
fn test_replay_simple() {
	run_model("replay-simple.vp", "a0f0");
}
#[test]
fn test_mwe() {
	run_model("mwe.vp", "c0");
}
#[test]
fn test_dh_equiv() {
	run_model("dh_equiv.vp", "c1c1c1e0");
}
#[test]
fn test_melanie_bugs() {
	run_model("melanie_bugs.vp", "c1c1c1c1c1a1");
}
#[test]
fn test_simple_equiv() {
	run_model("simple_equiv.vp", "e0");
}
#[test]
fn test_equivalence_halt_scope() {
	run_model("equivalence_halt_scope.vp", "e0");
}
#[test]
fn test_ordering_b() {
	run_model("ordering_b.vp", "c1a1");
}
#[test]
fn test_aead_leak() {
	run_model("aead_leak.vp", "c0");
}
#[test]
fn test_deep_nesting() {
	run_model("deep_nesting.vp", "c0c0c0e1a1");
}
#[test]
fn test_triple_dh() {
	run_model("triple_dh.vp", "c0c0a0e0");
}
#[test]
fn test_key_ratchet() {
	run_model("key_ratchet.vp", "c0c0c0a1a1a1");
}
#[test]
fn test_four_party() {
	run_model("four_party.vp", "c1a1a1a0");
	run_model_sessions("four_party.vp", 1, "c1a0a0a0");
}
#[test]
fn test_phase_forward_secrecy() {
	run_model("phase_forward_secrecy.vp", "c0a0e0");
}

#[test]
fn test_phase_tamper_then_compromise() {
	run_model("phase_tamper_then_compromise.vp", "c1c1c1c1");
}

#[test]
fn test_phase_tamper_without_compromise() {
	run_model("phase_tamper_without_compromise.vp", "c0c0");
}

#[test]
fn test_phase_tamper_compromise_three_phases() {
	run_model("phase_tamper_compromise_three_phases.vp", "c1");
}

#[test]
fn test_phase_retroactive_forgery() {
	run_model("phase_retroactive_forgery.vp", "c0a1");
}

#[test]
fn test_phase_retroactive_aead_bypass() {
	run_model("phase_retroactive_aead_bypass.vp", "c1a1");
}

#[test]
fn test_phase_signed_prekey() {
	run_model("phase_signed_prekey.vp", "c0");
}

#[test]
fn test_phase_unsigned_prekey() {
	run_model("phase_unsigned_prekey.vp", "c1");
}
#[test]
fn test_shamir_reconstruction() {
	run_model("shamir_reconstruction.vp", "c1c1e1");
}
#[test]
fn test_blind_signature() {
	run_model("blind_signature.vp", "c0c0a1");
}
#[test]
fn test_blind_signature_forgeable_with_factor() {
	run_model("blind_signature_forgeable_with_factor.vp", "c1");
}
#[test]
fn test_blind_signature_safe_without_factor() {
	run_model("blind_signature_safe_without_factor.vp", "c0");
}
#[test]
fn test_relay_not_forgery() {
	run_model("relay_not_forgery.vp", "a1");
}
#[test]
fn test_concat_bomb() {
	run_model("concat_bomb.vp", "c0c0c0c0c0a1");
}
#[test]
fn test_concat_bomb_leak() {
	run_model("concat_bomb_leak.vp", "c1c1c1c1c1a1");
	run_model_sessions("concat_bomb_leak.vp", 1, "c1c1c1c1c1a1");
}
#[test]
fn test_concat_bomb_unguarded() {
	run_model("concat_bomb_unguarded.vp", "c0c0c0c0c0a1");
}
#[test]
fn test_concat_bomb_equiv() {
	// Pinned at one session explicitly: the default is two, where this model
	// legitimately fails (test_session_concat_bomb_cross_feed).
	run_model_sessions("concat_bomb_equiv.vp", 1, "e0e0e0e0e0f0");
}
#[test]
fn test_passive_dh_chain() {
	run_model("passive_dh_chain.vp", "c0c0c0e0");
}
#[test]
fn test_double_ratchet() {
	run_model("double_ratchet.vp", "c0c0a0a0e0e0");
}
#[test]
fn test_many_principals() {
	run_model("many_principals.vp", "c1a1a1a1a1a1f1");
}
#[test]
fn test_psk_with_dh() {
	run_model("psk_with_dh.vp", "c0c0a1a1");
}
#[test]
fn test_piknik_signature_not_forgeable() {
	run_model_at(
		"examples/transport-layer/piknik.vp",
		"piknik.vp",
		"c0a1a1a1f0",
	);
}
#[test]
fn test_kem_secret_is_not_a_ciphertext() {
	run_model("kem_secret_is_not_a_ciphertext.vp", "c0");
}
#[test]
fn test_kem_real_ciphertext_still_breaks() {
	run_model("kem_real_ciphertext_still_breaks.vp", "c1");
}
#[test]
fn test_kem_secret_does_not_reveal_randomness() {
	run_model("kem_secret_does_not_reveal_randomness.vp", "c0");
}
#[test]
fn test_kem_decap_reveals_randomness() {
	run_model("kem_decap_reveals_randomness.vp", "c1c1");
}
#[test]
fn test_kem_decap_randomness_sealed() {
	run_model("kem_decap_randomness_sealed.vp", "c0c0");
}
#[test]
fn test_kem_roundtrip() {
	run_model("kem_roundtrip.vp", "c0a1");
}
#[test]
fn test_kem_signed_ct() {
	run_model("kem_signed_ct.vp", "c0a1");
}
#[test]
fn test_kem_unguarded_ek() {
	run_model("kem_unguarded_ek.vp", "c1a1");
}
#[test]
fn test_kem_ephemeral_forward_secrecy() {
	run_model("kem_ephemeral_forward_secrecy.vp", "c0");
}
#[test]
fn test_kem_encapsulation_randomness_leak() {
	run_model("kem_encapsulation_randomness_leak.vp", "c1c1");
}
#[test]
fn test_kem_hybrid_pq_broken() {
	run_model("kem_hybrid_pq_broken.vp", "c0");
}
#[test]
fn test_kem_hybrid_both_broken() {
	run_model("kem_hybrid_both_broken.vp", "c1");
}
#[test]
fn test_kem_reused_randomness() {
	run_model("kem_reused_randomness.vp", "e0e1");
}
#[test]
fn test_kem_secret_not_forgeable() {
	run_model("kem_secret_not_forgeable.vp", "c0c0");
}
#[test]
fn a_replayed_value_is_narrated_as_a_replay_and_not_as_a_forgery() {
	let (results, _) = crate::verify::verify("examples/test/hmac_ok.vp").expect("verify");
	let auth = results
		.iter()
		.find(|r| r.resolved)
		.expect("the authentication query fails");
	assert!(
		!auth.summary.contains("sent by Attacker"),
		"Alice did send this value, in another session; naming the attacker as its \
		 sender describes a forgery that did not happen. Narrated: {}",
		auth.summary
	);
	assert!(
		auth.summary.contains("another session"),
		"a replay is only legible if the trace says where the value came from. \
		 Narrated: {}",
		auth.summary
	);
	assert!(
		auth.summary.contains("not injective"),
		"the reader needs to be told which agreement property failed, or the \
		 verdict reads as a forgery. Narrated: {}",
		auth.summary
	);
}
#[test]
fn the_lowe_witness_replays_through_bob_before_it_learns_the_nonce() {
	let (results, _) =
		crate::verify::verify_with_sessions("examples/test/spore_ns_pk.vp", 1).expect("verify");
	let nr = results
		.iter()
		.find(|r| r.resolved && r.query.subject().is_ok_and(|c| &*c.name == "nr"))
		.expect("the confidentiality query on nr fails");
	let trace = nr.summary.as_str();
	let replays_to_bob = trace
		.lines()
		.position(|line| line.contains("replaces m1 ") && line.contains(" to Bob"));
	let learns_nr = trace.lines().position(|line| line.contains("obtaining nr"));
	let (Some(replays_to_bob), Some(learns_nr)) = (replays_to_bob, learns_nr) else {
		panic!(
			"the witness must both reseal Alice@2's request to Bob and open m3@2 for nr. \
			 Narrated: {trace}"
		);
	};
	assert!(
		replays_to_bob < learns_nr,
		"the attacker learns nr by opening m3@2, which Alice@2 only sends because the \
		 resealed request reached Bob. A trace printing the two the other way round \
		 explains the attack with a value it has not yet obtained. Narrated: {trace}"
	);
}
#[test]
fn a_signing_oracle_witness_names_the_query_that_invoked_it() {
	let (results, _) =
		crate::verify::verify("examples/test/blind_signing_oracle.vp").expect("verify");
	let open = results
		.iter()
		.find(|r| {
			r.resolved
				&& r.query
					.message
					.constant()
					.is_ok_and(|c| &*c.name == "note_open")
		})
		.expect("the note_open authentication query fails");
	assert!(
		open.summary.contains("blinded_open"),
		"the attacker holds SIGN(sk_open, nil) only because it blinded the oracle with nil \
		 first, and the delivered note_open is nil, whose own record explains nothing. A \
		 witness that omits the blinding step cannot be read in the order it is printed. \
		 Narrated: {}",
		open.summary
	);
}
#[test]
fn a_replayed_wire_value_is_stepped_as_a_replay_not_a_substitution() {
	let (results, _) = crate::verify::verify("examples/test/hmac_ok.vp").expect("verify");
	let auth = results
		.iter()
		.find(|r| r.resolved)
		.expect("the authentication query fails");
	assert!(
		auth.summary.contains("Attacker replays ciphertext"),
		"the attacker copied a value off the wire; a step saying it replaced one \
		 invites the reader to look for a forgery that is not there. Narrated: {}",
		auth.summary
	);
	assert!(
		!auth.summary.contains("Attacker replaces ciphertext"),
		"a replay and a substitution are different attacker actions and must not \
		 share a step wording. Narrated: {}",
		auth.summary
	);
}
#[test]
fn a_replay_witness_is_minimized_rather_than_disclosed_as_unconfirmed() {
	let (results, _) = crate::verify::verify("examples/test/key_ratchet.vp").expect("verify");
	let auth = results
		.iter()
		.find(|r| r.resolved && r.query.message.constant().is_ok_and(|c| &*c.name == "e1"))
		.expect("the e1 authentication query fails");
	let actions: Vec<&str> = auth
		.summary
		.lines()
		.filter_map(|line| line.split_once("Attacker "))
		.map(|(_, action)| action)
		.collect();
	assert!(
		matches!(actions[..], [nonce, message]
			if nonce.starts_with("replays n_e1 ") && message.starts_with("replays e1 ")),
		"replaying the one message that carries e1 reproduces the duplicate acceptance, so \
		 the minimized witness is that message's two values and no install on a later \
		 flight. Narrated: {}",
		auth.summary
	);
}
#[test]
fn aead_nonce_reuse_models() {
	run_model_sessions("aead_nonce_reuse_sessions_retag.vp", 1, "a0");
	run_model_sessions("aead_nonce_reuse_sessions_retag.vp", 2, "a1");
	run_model_sessions("aead_nonce_fresh_sessions_retag.vp", 1, "a0");
	run_model_sessions("aead_nonce_fresh_sessions_retag.vp", 2, "a0");
	run_model("aead_nonce_reuse_counter.vp", "c0c0");
	run_model("aead_nonce_reuse_counter_known.vp", "c1");
	run_model("aead_nonce_reuse_same_plaintext_different_ad.vp", "c0");
	run_model_sessions("aead_nonce_reuse_same_plaintext_retag.vp", 1, "a1");
	run_model_sessions("aead_nonce_reuse_same_ciphertext_no_retag.vp", 1, "a0");
	run_model_sessions("aead_nonce_reuse_same_ciphertext_no_retag.vp", 2, "a1");
	run_model("aead_nonce_reuse_retag_late_key.vp", "a1");
	run_model_sessions("aead_nonce_reuse_retag_late_key.vp", 1, "a1");
	run_model_sessions("aead_nonce_reuse_same_ciphertext_late_key.vp", 1, "a0");
	run_model_sessions("aead_nonce_reuse_same_ciphertext_late_key.vp", 2, "a1");
	run_model("aead_nonce_reuse_other_nonce_holds.vp", "c1c0");
	run_model("aead_nonce_needed_to_decrypt.vp", "c0");
	run_model_err("err_aead_wrong_nonce.vp", "cannot succeed as written");
	run_model_err(
		"err_aead_three_arguments.vp",
		"takes 4 arguments, but 3 were given",
	);
	run_model_sessions("aead_nonce_reuse_forgery.vp", 1, "a1");
	run_model_sessions("aead_nonce_reuse_forgery.vp", 2, "a1");
	run_model_sessions("aead_nonce_distinct_forgery_holds.vp", 1, "a0");
	run_model("aead_nonce_reuse_chosen_plaintext.vp", "c1");
	run_model_sessions("aead_nonce_reuse_chosen_plaintext.vp", 1, "c1");
	run_model("aead_nonce_reuse_chosen_plaintext_unknown.vp", "c0");
	run_model_sessions("aead_nonce_reuse_chosen_plaintext_unknown.vp", 1, "c0");
	run_model_sessions("aead_nonce_reuse_attacker_supplied.vp", 1, "c0");
	run_model_sessions("aead_nonce_reuse_attacker_supplied.vp", 2, "c0");
	run_model_sessions("aead_nonce_reuse_attacker_supplied_retag.vp", 1, "a0");
	run_model_sessions("aead_nonce_reuse_attacker_supplied_retag.vp", 2, "a1");
	run_model_sessions(
		"aead_nonce_reuse_attacker_supplied_retag_unguarded.vp",
		1,
		"a0",
	);
	run_model_sessions(
		"aead_nonce_reuse_attacker_supplied_retag_unguarded.vp",
		2,
		"a1",
	);
	for sessions in [1, 2] {
		run_model_sessions(
			"aead_nonce_reuse_attacker_supplied_retag_unguarded_bound.vp",
			sessions,
			"a0",
		);
		run_model_sessions(
			"aead_nonce_reuse_attacker_supplied_retag_scenarios.vp",
			sessions,
			"a1",
		);
	}
	run_model_sessions("aead_nonce_two_executions_not_a_reuse.vp", 1, "c0");
	run_model_sessions("aead_nonce_two_executions_not_a_reuse.vp", 2, "c0");
	run_model_sessions("aead_nonce_reuse_rewrite_known_field.vp", 1, "c0a0");
	run_model_sessions("aead_nonce_reuse_rewrite_known_field.vp", 2, "c0a1");
	run_model(
		"aead_nonce_reuse_rewrite_known_field_fresh_nonce.vp",
		"c0a0",
	);
	run_model_sessions(
		"aead_nonce_reuse_rewrite_known_field_fresh_nonce.vp",
		1,
		"c0a0",
	);
	run_model_sessions("aead_nonce_reuse_splice_fields.vp", 1, "c0a0");
	run_model_sessions("aead_nonce_reuse_splice_fields.vp", 2, "c0a1");
	run_model("aead_nonce_reuse_splice_fields_bound.vp", "c0a0");
	run_model_sessions("aead_nonce_reuse_splice_fields_bound.vp", 1, "c0a0");
	run_model("aead_nonce_reuse_known_field_reveals.vp", "c1c0c0c0");
	run_model_sessions("aead_nonce_reuse_known_field_reveals.vp", 1, "c1c0c0c0");
	run_model("aead_nonce_reuse_known_field_reveals_hidden.vp", "c0c0c0c0");
	run_model_sessions(
		"aead_nonce_reuse_known_field_reveals_hidden.vp",
		1,
		"c0c0c0c0",
	);
}

#[test]
fn a_known_tuple_covers_only_its_own_fields_of_a_wider_one() {
	for sessions in [1, 2] {
		run_model_sessions("aead_nonce_reuse_shorter_known.vp", sessions, "c1c0c1c0");
		run_model_sessions(
			"aead_nonce_reuse_shorter_known_equal.vp",
			sessions,
			"c1c1c1c1",
		);
		run_model_sessions("aead_nonce_reuse_shorter_known_forgery.vp", sessions, "e0");
		run_model_sessions(
			"aead_nonce_reuse_shorter_known_forgery_equal.vp",
			sessions,
			"e1",
		);
	}
}

#[test]
fn later_leak_key_slot_extension() {
	run_model_sessions("kem_key_confusion_later_leak.vp", 1, "c0");
	run_model_sessions("kem_key_confusion_later_leak.vp", 2, "c1");
	run_model("kem_key_confusion_later_leak_tagged.vp", "c0");
	run_model_sessions("kem_key_confusion_later_leak_tagged.vp", 1, "c0");
}

#[test]
fn a_false_attack_pin_survives_at_one_session() {
	run_model_sessions("foreign_halt_no_oracle.vp", 1, "a0");
	run_model_sessions("aead_replay_not_forgery.vp", 1, "a0c0");
	run_model_sessions("relay_not_forgery.vp", 1, "a0");
	run_model_sessions("auth_with_signing_false-attack.vp", 1, "c0a1a0");
	run_model_sessions("phase_retroactive_forgery.vp", 1, "c0a0");
	let (_, code) = crate::verify::verify_with_sessions("examples/transport-layer/piknik.vp", 1)
		.expect("piknik verifies");
	assert_eq!(
		code, "c0a0a0a0f0",
		"these four models exist to pin that something is NOT a forgery. At two \
		 sessions each also admits a replay, and a replay reports a1 -- which is the \
		 same letter a regression of the original bug would report. One session has \
		 no sibling run to replay from, so it is the only place the original claim \
		 is still pinned on its own."
	);
}
#[test]
fn test_tls13_0rtt() {
	run_model_at(
		"examples/transport-layer/tls13-0rtt.vp",
		"tls13-0rtt.vp",
		"c1c0a1a0",
	);
}
#[test]
fn test_kem_freshness() {
	run_model("kem_freshness.vp", "f0f1");
}
#[test]
fn test_bypass_witness_narration() {
	run_model("bypass_witness_narration.vp", "c0a1");
}
#[test]
fn a_witness_narrates_only_actions_the_attacker_can_take() {
	let (results, _) =
		crate::verify::verify("examples/test/bypass_witness_narration.vp").expect("verify");
	let auth = results
		.iter()
		.find(|r| r.resolved)
		.expect("the authentication query fails");
	let replaced: Vec<&str> = auth
		.summary
		.lines()
		.filter_map(|line| line.split_once("Attacker replaces "))
		.filter_map(|(_, rest)| rest.split_once(" (sent by "))
		.flat_map(|(names, _)| names.split(", "))
		.collect();
	assert!(
		!replaced.contains(&"decrypted_file_alice_a"),
		"decrypted_file_alice_a is Bob's own computation: no wire crosses it, so a \
		 trace claiming the attacker replaces it describes an action no attacker can \
		 take. Narrated: {}",
		auth.summary
	);
	assert!(
		replaced.contains(&"g_file_alice_a_key"),
		"the forgery is only accepted because the ephemeral public key was \
		 substituted; a trace without that step hides the attack's load-bearing \
		 move. Narrated: {}",
		auth.summary
	);
	assert!(
		auth.summary.contains("is successfully used in AEAD_DEC"),
		"the value is used in Bob's decryption; naming the slot whose injected \
		 key happens to share a term reports a usage that never happened. \
		 Narrated: {}",
		auth.summary
	);
}

// ---------------------------------------------------------------------------
// Models added in the 2026-08 coverage pass. Every expected verdict below is
// argued in the corresponding model's own header comment in examples/test/,
// which is where the reasoning belongs; this file only pins the codes.
// ---------------------------------------------------------------------------
#[test]
fn test_anonymous_constants_many() {
	run_model("anonymous_constants_many.vp", "c0c0a0");
}
#[test]
fn test_assert_nested_deep() {
	run_model("assert_nested_deep.vp", "a1a1");
}
#[test]
fn test_blind_double_blinded() {
	run_model("blind_double_blinded.vp", "c1c0");
}
#[test]
fn test_blind_factor_leaked() {
	run_model("blind_factor_leaked.vp", "c1c0c0");
}
#[test]
fn test_blind_message_substituted() {
	run_model("blind_message_substituted.vp", "a1c0");
}
#[test]
fn test_blind_signing_oracle() {
	run_model("blind_signing_oracle.vp", "a1a1");
	run_model_sessions("blind_signing_oracle.vp", 1, "a1a1");
}
#[test]
fn test_blind_unblind_wrong_factor() {
	run_model("blind_unblind_wrong_factor.vp", "c0e1");
}
#[test]
fn test_broadcast_one_malicious_member() {
	run_model("broadcast_one_malicious_member.vp", "c1c0c0");
}
#[test]
fn test_cap_aead_weak_forgeable_matrix() {
	run_model("cap_aead_weak_forgeable_matrix.vp", "c1c0c1a1a1a1");
}
#[test]
fn test_cap_err_hkdf_weak() {
	run_model_err(
		"cap_err_hkdf_weak.vp",
		"HKDF does not support the `weak` parameter",
	);
}
#[test]
fn test_cap_err_mac_malleable() {
	run_model_err("cap_err_mac_malleable.vp", "did you mean `MAC[forgeable]`");
}
#[test]
fn test_cap_forgeable_cert_chain() {
	run_model("cap_forgeable_cert_chain.vp", "c1c1a1a1");
	run_model_sessions("cap_forgeable_cert_chain.vp", 1, "c1c1a1a1");
}
#[test]
fn test_cap_forgeable_mac() {
	run_model("cap_forgeable_mac.vp", "a1a1");
}
#[test]
fn test_cap_malleable_from_phase() {
	run_model("cap_malleable_from_phase.vp", "a1a1");
}
#[test]
fn test_cap_malleable_key_scoped() {
	run_model("cap_malleable_key_scoped.vp", "a1a1");
}
#[test]
fn test_cap_weak_enc() {
	run_model("cap_weak_enc.vp", "c1c0c0");
}
#[test]
fn test_cap_weak_hash_chain() {
	run_model("cap_weak_hash_chain.vp", "c1c0c1c1");
}
#[test]
fn test_cap_weak_layered_onsets() {
	run_model("cap_weak_layered_onsets.vp", "c1c1c0c0");
}
#[test]
fn test_cap_weak_pke_enc() {
	run_model("cap_weak_pke_enc.vp", "c1c0c0");
}
#[test]
fn test_cap_weak_pubkey_pke() {
	run_model("cap_weak_pubkey_pke.vp", "c1c0c1c0");
}
#[test]
fn test_checked_order_halt() {
	run_model("checked_order_halt.vp", "a1a1");
}
#[test]
fn test_concat_arity_roundtrip() {
	run_model("concat_arity_roundtrip.vp", "e0e0e0e1");
}
#[test]
fn test_concat_five_split_five() {
	run_model("concat_five_split_five.vp", "c0e0e1");
}
#[test]
fn test_concat_nested_projection() {
	run_model("concat_nested_projection.vp", "e0e1c0");
}
#[test]
fn test_cross_protocol_message_confusion() {
	run_model("cross_protocol_message_confusion.vp", "a1a1");
}
#[test]
fn test_dec_bypass_leaked_key() {
	run_model("dec_bypass_leaked_key.vp", "a1a1");
}
#[test]
fn test_dh_exponent_reuse() {
	run_model("dh_exponent_reuse.vp", "c1c0c0");
}
#[test]
fn test_dh_key_confirmation() {
	run_model("dh_key_confirmation.vp", "c0a0e1");
	run_model_sessions("dh_key_confirmation.vp", 1, "c0a0e1");
}
#[test]
fn test_dh_mitm_half_guarded() {
	run_model("dh_mitm_half_guarded.vp", "c0c1");
}
#[test]
fn test_dh_psk_hybrid() {
	run_model("dh_psk_hybrid.vp", "c0c1");
}
#[test]
fn test_dh_pubkey_leak_not_exponent() {
	run_model("dh_pubkey_leak_not_exponent.vp", "c0c0c1");
}
#[test]
fn test_dh_signed_ephemeral() {
	run_model("dh_signed_ephemeral.vp", "a1a1c0c1");
}
#[test]
fn test_dh_three_party_hub() {
	run_model("dh_three_party_hub.vp", "c1c1c0");
}
#[test]
fn test_dh_x3dh_signed_prekey() {
	run_model("dh_x3dh_signed_prekey.vp", "c0a1e1");
}
#[test]
fn test_downgrade_algorithm_choice() {
	run_model_sessions("downgrade_algorithm_choice.vp", 1, "c1a1c0a0");
	run_model("downgrade_algorithm_choice.vp", "c1a1c0a1");
}
#[test]
fn test_eap_tunnel_channel_binding() {
	run_model("eap_tunnel_channel_binding.vp", "e0e1c0");
}
#[test]
fn test_equiv_aead_ad_mismatch() {
	run_model("equiv_aead_ad_mismatch.vp", "e0e1c0");
}
#[test]
fn test_equiv_dh_cross_principal() {
	run_model("equiv_dh_cross_principal.vp", "e0e1");
}
#[test]
fn test_equiv_kem_roundtrip() {
	run_model("equiv_kem_roundtrip.vp", "e0e1c0");
}
#[test]
fn test_equiv_pke_halt_scope() {
	run_model("equiv_pke_halt_scope.vp", "e0c0");
}
#[test]
fn test_equiv_ratchet_desync() {
	run_model("equiv_ratchet_desync.vp", "e0e1");
}
#[test]
fn test_equiv_shamir_all_pairs() {
	run_model("equiv_shamir_all_pairs.vp", "e0e0e1");
}
#[test]
fn test_relay_rewrap_oracle() {
	run_model("relay_rewrap_oracle.vp", "c1");
}
#[test]
fn test_relay_rewrap_no_oracle() {
	run_model("relay_rewrap_no_oracle.vp", "c0");
}
#[test]
fn test_equiv_forged_bundle_far_fields() {
	run_model_sessions("equiv_forged_bundle_far_fields.vp", 1, "e1e1e1");
}
#[test]
fn test_equiv_forged_bundle_far_fields_two_sessions() {
	run_model_sessions("equiv_forged_bundle_far_fields.vp", 2, "e1e1e1");
}
#[test]
fn test_equiv_forged_bundle_leaked_key() {
	run_model("equiv_forged_bundle_leaked_key.vp", "c1e1");
}
#[test]
fn test_equiv_sealed_bundle_holds() {
	run_model("equiv_sealed_bundle_holds.vp", "c0e0");
}
#[test]
fn test_equiv_guarded_bundle_holds() {
	run_model("equiv_guarded_bundle_holds.vp", "e0");
}
#[test]
fn test_unlink_forged_bundle_not_a_link() {
	run_model("unlink_forged_bundle_not_a_link.vp", "u0e1");
}
#[test]
fn test_equiv_three_constants() {
	run_model("equiv_three_constants.vp", "e0e1e0");
}
#[test]
fn test_equiv_unblind_roundtrip() {
	run_model("equiv_unblind_roundtrip.vp", "e0e1");
}
#[test]
fn test_flawed_anonymous_chat() {
	run_model("flawed_anonymous_chat.vp", "c1c1a1a1");
}
#[test]
fn test_flawed_blind_factor_public() {
	run_model("flawed_blind_factor_public.vp", "c1c1u1");
}
#[test]
fn test_flawed_debug_logging() {
	run_model("flawed_debug_logging.vp", "c1c1c1c1");
}
#[test]
fn test_flawed_downgrade_to_plaintext() {
	run_model("flawed_downgrade_to_plaintext.vp", "c1a1a1");
}
#[test]
fn test_flawed_encrypt_only_no_integrity() {
	run_model("flawed_encrypt_only_no_integrity.vp", "a1a1");
}
#[test]
fn test_flawed_escrow_master_key() {
	run_model("flawed_escrow_master_key.vp", "c1c1c1c1");
}
#[test]
fn test_flawed_hash_only_authentication() {
	run_model("flawed_hash_only_authentication.vp", "a1a1a1");
}
#[test]
fn test_flawed_kem_no_binding() {
	run_model("flawed_kem_no_binding.vp", "c1c1a1");
}
#[test]
fn test_flawed_nested_weak_layers() {
	run_model("flawed_nested_weak_layers.vp", "c1c1c1c1");
}
#[test]
fn test_flawed_psk_from_serial() {
	run_model("flawed_psk_from_serial.vp", "c1c1a1");
}
#[test]
fn test_flawed_pubkey_directory() {
	run_model("flawed_pubkey_directory.vp", "c1c1a1");
}
#[test]
fn test_flawed_resumption_ticket() {
	run_model("flawed_resumption_ticket.vp", "c1c1a1");
}
#[test]
fn test_flawed_shamir_broadcast() {
	run_model("flawed_shamir_broadcast.vp", "c1c1c1");
}
#[test]
fn test_flawed_shared_secret_broadcast() {
	run_model("flawed_shared_secret_broadcast.vp", "c1c1a1");
}
#[test]
fn test_flawed_signed_public_only() {
	run_model("flawed_signed_public_only.vp", "a1a1");
}
#[test]
fn test_flawed_static_timestamps() {
	run_model("flawed_static_timestamps.vp", "f1f1f1");
}
#[test]
fn test_flawed_trust_on_first_use() {
	run_model("flawed_trust_on_first_use.vp", "c1c1a1");
}
#[test]
fn test_forwarding_without_reencryption() {
	run_model("forwarding_without_reencryption.vp", "c1c0");
}
#[test]
fn test_freshness_concat_fields() {
	run_model("freshness_concat_fields.vp", "f0f1f0");
}
#[test]
fn test_freshness_deep_chain() {
	run_model("freshness_deep_chain.vp", "f1f0");
}
#[test]
fn test_freshness_dh_static() {
	run_model("freshness_dh_static.vp", "f1f0");
}
#[test]
fn test_freshness_hkdf_salt() {
	run_model("freshness_hkdf_salt.vp", "f0f1");
}
#[test]
fn test_freshness_kem_secret() {
	run_model("freshness_kem_secret.vp", "f0f1");
}
#[test]
fn test_freshness_shamir_share() {
	run_model("freshness_shamir_share.vp", "f1f0");
}
#[test]
fn test_freshness_unguarded_wire() {
	run_model("freshness_unguarded_wire.vp", "f0f1");
}
#[test]
fn test_guard_bypass_signverif() {
	run_model("guard_bypass_signverif.vp", "a0a1");
}
#[test]
fn test_hash_arity_distinguishes() {
	run_model("hash_arity_distinguishes.vp", "e1e1c0");
}
#[test]
fn test_hash_five_weak() {
	run_model("hash_five_weak.vp", "c1c1c0c0");
}
#[test]
fn test_hkdf_five_outputs() {
	run_model("hkdf_five_outputs.vp", "c0c1e1");
}
#[test]
fn test_hkdf_salt_swap() {
	run_model("hkdf_salt_swap.vp", "c0a1e1");
}
#[test]
fn test_identity_misbinding_uks() {
	run_model("identity_misbinding_uks.vp", "a1a1");
}
#[test]
fn test_kem_direction_reflection() {
	run_model("kem_direction_reflection.vp", "a1a0");
}
#[test]
fn test_kem_pke_hybrid() {
	run_model("kem_pke_hybrid.vp", "c0c0c1c1");
}
#[test]
fn test_kerberos_kdc_compromise() {
	run_model("kerberos_kdc_compromise.vp", "c1c1c0a1");
}
#[test]
fn test_key_reuse_sign_and_dh() {
	run_model("key_reuse_sign_and_dh.vp", "c1c0");
}
#[test]
fn test_leak_of_derived_not_root() {
	run_model("leak_of_derived_not_root.vp", "c0c1c1c0");
}
#[test]
fn test_mac_then_encrypt_order() {
	run_model("mac_then_encrypt_order.vp", "a1a1");
}
#[test]
fn test_mutual_auth_both_directions() {
	run_model("mutual_auth_both_directions.vp", "a0a1");
}
#[test]
fn test_nil_as_key() {
	run_model("nil_as_key.vp", "c1c0c1");
}
#[test]
fn test_noise_nk_anonymous_initiator() {
	run_model("noise_nk_anonymous_initiator.vp", "c0a1");
}
#[test]
fn test_noise_xx_mutual() {
	run_model("noise_xx_mutual.vp", "c1a1a1");
}
#[test]
fn test_nonce_echo_reflection() {
	run_model("nonce_echo_reflection.vp", "e0e1");
}
#[test]
fn test_oauth_code_interception() {
	run_model("oauth_code_interception.vp", "c1a1a0");
}
#[test]
fn test_otp_counter_freshness() {
	run_model("otp_counter_freshness.vp", "f1f0c0");
}
#[test]
fn test_phase_ad_reuse() {
	run_model_sessions("phase_ad_reuse.vp", 1, "a1a0");
	run_model("phase_ad_reuse.vp", "a1a1");
}
#[test]
fn test_phase_equiv_rotation() {
	run_model("phase_equiv_rotation.vp", "e0e1");
}
#[test]
fn test_phase_four_deep() {
	run_model("phase_four_deep.vp", "c0c1c1c1");
}
#[test]
fn test_phase_guard_dropped_later() {
	run_model("phase_guard_dropped_later.vp", "c0c1");
}
#[test]
fn test_phase_kem_harvest_later() {
	run_model("phase_kem_harvest_later.vp", "c1c0");
}
#[test]
fn test_phase_key_rotation() {
	run_model("phase_key_rotation.vp", "c0c1c1");
}
#[test]
fn test_phase_shamir_release() {
	run_model("phase_shamir_release.vp", "c1c0");
}
#[test]
fn test_phase_signing_key_leak() {
	run_model("phase_signing_key_leak.vp", "a0a1");
}
#[test]
fn test_phase_unlink_window() {
	run_model("phase_unlink_window.vp", "u1u0");
}
#[test]
fn test_pke_no_sender_authentication() {
	run_model("pke_no_sender_authentication.vp", "a1a0");
}
#[test]
fn test_pke_onion_two_layers() {
	run_model("pke_onion_two_layers.vp", "c0c1");
}
#[test]
fn test_pke_replay_wrong_recipient() {
	run_model("pke_replay_wrong_recipient.vp", "e0e1c0");
}
#[test]
fn test_pubkey_of_pubkey_rejected() {
	run_model_err(
		"pubkey_of_pubkey_rejected.vp",
		"`PUBKEY` cannot take `PUBKEY` as its first argument",
	);
}
#[test]
fn test_receipt_chain_broken_link() {
	run_model("receipt_chain_broken_link.vp", "a1a1");
}
#[test]
fn test_relay_four_hops() {
	run_model_sessions("relay_four_hops.vp", 1, "c0a1a1");
	run_model_sessions("relay_four_hops.vp", 2, "c0a1a1");
}
#[test]
fn test_ringsign_forgeable_cap() {
	run_model("ringsign_forgeable_cap.vp", "a1a1");
	run_model_sessions("ringsign_forgeable_cap.vp", 1, "a1a1");
}
#[test]
fn test_ringsign_ring_order() {
	run_model("ringsign_ring_order.vp", "e0e1a0");
}
#[test]
fn test_ringsign_ring_substituted() {
	run_model("ringsign_ring_substituted.vp", "a1");
}
#[test]
fn test_session_ad_binding_one_session() {
	run_model_sessions("session_ad_binding.vp", 1, "e0e0");
}
#[test]
fn test_session_ad_binding_two_sessions() {
	run_model_sessions("session_ad_binding.vp", 2, "e1e0");
}
#[test]
fn test_session_blind_stable_one_session() {
	run_model_sessions("session_blind_stable.vp", 1, "c0a0");
}
#[test]
fn test_session_blind_stable_two_sessions() {
	run_model_sessions("session_blind_stable.vp", 2, "c0a0");
}
#[test]
fn test_session_dh_static_cross_one_session() {
	run_model_sessions("session_dh_static_cross.vp", 1, "c0e0");
}
#[test]
fn test_session_dh_static_cross_two_sessions() {
	run_model_sessions("session_dh_static_cross.vp", 2, "c0e1");
}
#[test]
fn test_session_equiv_stable_one_session() {
	run_model_sessions("session_equiv_stable.vp", 1, "e0");
}
#[test]
fn test_session_equiv_stable_two_sessions() {
	run_model_sessions("session_equiv_stable.vp", 2, "e0");
}
#[test]
fn test_session_guard_stable_one_session() {
	run_model_sessions("session_guard_stable.vp", 1, "c0c1");
}
#[test]
fn test_session_guard_stable_two_sessions() {
	run_model_sessions("session_guard_stable.vp", 2, "c0c1");
}
#[test]
fn test_session_hkdf_cross_feed_one_session() {
	run_model_sessions("session_hkdf_cross_feed.vp", 1, "c0e0");
}
#[test]
fn test_session_hkdf_cross_feed_two_sessions() {
	run_model_sessions("session_hkdf_cross_feed.vp", 2, "c0e1");
}
#[test]
fn test_session_mac_key_rotation_one_session() {
	run_model_sessions("session_mac_key_rotation.vp", 1, "e0e0");
}
#[test]
fn test_session_mac_key_rotation_two_sessions() {
	run_model_sessions("session_mac_key_rotation.vp", 2, "e1e0");
}
#[test]
fn test_session_pke_cross_feed_one_session() {
	run_model_sessions("session_pke_cross_feed.vp", 1, "c0e0");
}
#[test]
fn test_session_pke_cross_feed_two_sessions() {
	run_model_sessions("session_pke_cross_feed.vp", 2, "c0e1");
}
#[test]
fn test_session_ringsign_stable_one_session() {
	run_model_sessions("session_ringsign_stable.vp", 1, "a0");
}
#[test]
fn test_session_ringsign_stable_two_sessions() {
	run_model_sessions("session_ringsign_stable.vp", 2, "a1");
}
#[test]
fn test_session_shamir_dealer_cross_one_session() {
	run_model_sessions("session_shamir_dealer_cross.vp", 1, "c0");
}
#[test]
fn test_session_shamir_dealer_cross_two_sessions() {
	run_model_sessions("session_shamir_dealer_cross.vp", 2, "c0");
}
#[test]
fn test_session_sign_oracle_cross_one_session() {
	run_model_sessions("session_sign_oracle_cross.vp", 1, "a0");
}
#[test]
fn test_session_sign_oracle_cross_two_sessions() {
	run_model_sessions("session_sign_oracle_cross.vp", 2, "a0");
}
#[test]
fn test_session_three_party_relay_one_session() {
	run_model_sessions("session_three_party_relay.vp", 1, "c0a1");
}
#[test]
fn test_session_three_party_relay_two_sessions() {
	run_model_sessions("session_three_party_relay.vp", 2, "c0a1");
}
#[test]
fn test_shamir_cross_dealer_join() {
	run_model("shamir_cross_dealer_join.vp", "c0c0e1");
}
#[test]
fn test_shamir_escrow_dh() {
	run_model("shamir_escrow_dh.vp", "c1c1");
}
#[test]
fn test_shamir_join_same_share() {
	run_model("shamir_join_same_share.vp", "c0c1");
}
#[test]
fn test_shamir_outer_shares() {
	run_model("shamir_outer_shares.vp", "c1c0");
}
#[test]
fn test_sigma_i() {
	run_model("sigma_i.vp", "c0a0a0e1");
}
#[test]
fn test_signverif_unchecked() {
	run_model("signverif_unchecked.vp", "a0a1");
}
#[test]
fn test_split_narrower_than_concat() {
	run_model("split_narrower_than_concat.vp", "e0e0e1c0");
}
#[test]
fn test_split_stuck_halts() {
	run_model("split_stuck_halts.vp", "a1a1");
}
#[test]
fn test_station_to_station() {
	run_model("station_to_station.vp", "c0c0a0a0e1");
}
#[test]
fn test_two_phase_commit_forged_ack() {
	run_model("two_phase_commit_forged_ack.vp", "a1a0");
}
#[test]
fn test_unlink_blind_active() {
	run_model("unlink_blind_active.vp", "u1u0");
}
#[test]
fn test_unlink_kem_decap_identifying() {
	run_model("unlink_kem_decap_identifying.vp", "u1u0");
}
#[test]
fn test_unlink_pke_recipient() {
	run_model("unlink_pke_recipient.vp", "u1u0");
}
#[test]
fn test_unlink_shamir_origin() {
	run_model("unlink_shamir_origin.vp", "u1u0");
}
#[test]
fn test_webauthn_origin_binding() {
	run_model("webauthn_origin_binding.vp", "e0e1");
}
#[test]
fn test_wireguard_static_fetched() {
	run_model("wireguard_static_fetched.vp", "c1a1");
}

#[test]
fn the_json_report_carries_query_ranges_and_step_kinds() {
	let (report, source) =
		crate::verify::verify_report_with_source("examples/test/hmac_ok.vp", 2).expect("verifies");
	let run = crate::report::Run::of(
		"test",
		&[("examples/test/hmac_ok.vp".to_string(), Ok(report))],
		std::slice::from_ref(&source),
	);
	let json = serde_json::to_string(&run).expect("serializes");
	assert!(json.contains(r#""ok":true"#), "{json}");
	assert!(json.contains(r#""range":{"start":"#), "{json}");
	assert!(json.contains(r#""kind":"confidentiality""#), "{json}");
	assert!(
		!json.contains(r#""Query":"#),
		"old capitalised keys are gone: {json}"
	);
}
#[test]
fn test_forged_key_swap_bare() {
	run_model("forged_key_swap_bare.vp", "c1");
}
#[test]
fn test_forged_key_swap_bare_one_session() {
	run_model_sessions("forged_key_swap_bare.vp", 1, "c1");
}
#[test]
fn test_forged_key_swap_bundled() {
	run_model("forged_key_swap_bundled.vp", "c1c0");
}
#[test]
fn test_forged_key_swap_bundled_one_session() {
	run_model_sessions("forged_key_swap_bundled.vp", 1, "c1c0");
}
#[test]
fn test_witness_key_swap_bundled() {
	run_model("witness_key_swap_bundled.vp", "e0");
}
#[test]
fn test_forged_statement_rebuilt() {
	run_model("forged_statement_rebuilt.vp", "c1c1");
}
#[test]
fn test_forged_statement_rebuilt_one_session() {
	run_model_sessions("forged_statement_rebuilt.vp", 1, "c1c1");
}
#[test]
fn test_forged_statement_rebuilt_without_the_signature_query() {
	for sessions in [1, 2] {
		run_model_sessions("forged_statement_rebuilt_secret_only.vp", sessions, "c1");
		run_model_sessions("forged_statement_bound_key_secret_only.vp", sessions, "c0");
	}
}
#[test]
fn test_witness_statement_rebuilt() {
	run_model("witness_statement_rebuilt.vp", "e0");
}
#[test]
fn test_forged_statement_on_wire() {
	run_model("forged_statement_on_wire.vp", "c1c1");
}
#[test]
fn test_relay_forward_before_check() {
	run_model("relay_forward_before_check.vp", "a1");
}
#[test]
fn test_relay_forward_before_check_one_session() {
	run_model_sessions("relay_forward_before_check.vp", 1, "a1");
}
#[test]
fn test_relay_halt_before_forward_leaked() {
	run_model("relay_halt_before_forward_leaked.vp", "a1");
}
#[test]
fn test_relay_halt_before_forward_leaked_one_session() {
	run_model_sessions("relay_halt_before_forward_leaked.vp", 1, "a1");
}
#[test]
fn test_aead_nonce_reuse_partner_unreached() {
	run_model("aead_nonce_reuse_partner_unreached.vp", "c1");
	run_model_sessions("aead_nonce_reuse_partner_unreached.vp", 1, "c1");
}
#[test]
fn test_causal_late_leak() {
	run_model("causal_late_leak.vp", "a1");
	run_model_sessions("causal_late_leak.vp", 1, "a0");
	for sessions in [1, 2] {
		run_model_sessions("causal_late_leak_forged_trigger.vp", sessions, "a1");
	}
}
#[test]
fn test_equivalence_unused_received() {
	run_model("equivalence_unused_received.vp", "e1");
	run_model_sessions("equivalence_unused_received.vp", 1, "e1");
}
#[test]
fn test_auth_accept_then_split_halt() {
	for sessions in [1, 2] {
		run_model_sessions("auth_accept_then_split_halt.vp", sessions, "a1");
	}
	run_model_sessions("auth_accept_then_split_halt_later_use.vp", 1, "a0");
	run_model("auth_accept_then_split_halt_later_use.vp", "a1");
}
#[test]
fn test_split_checked_partial_output() {
	run_model_sessions("split_checked_partial_output.vp", 1, "c0e0");
	run_model("split_checked_partial_output.vp", "c0e1");
	for sessions in [1, 2] {
		run_model_sessions("split_checked_partial_output_full.vp", sessions, "c1e1");
	}
}
#[test]
fn a_failed_checked_assignment_holds_no_output_for_any_query() {
	run_model_sessions("failed_check_output_not_disclosed.vp", 1, "c0c0e0");
	run_model("failed_check_output_not_disclosed.vp", "c0c0e1");
	for sessions in [1, 2] {
		run_model_sessions("failed_check_output_disclosed.vp", sessions, "c1c0e1");
		run_model_sessions("unlink_failed_check_output.vp", sessions, "u0");
		run_model_sessions("unlink_failed_check_output_unchecked.vp", sessions, "u1");
	}
}
#[test]
fn test_equivalence_nil_payload() {
	for sessions in [1, 2] {
		run_model_sessions("equivalence_nil_payload.vp", sessions, "e1");
		run_model_sessions("equivalence_nil_payload_guarded.vp", sessions, "e0");
	}
}
#[test]
fn test_blind_signature_attacker_unblinds() {
	run_model("blind_signature_attacker_unblinds.vp", "c1");
	run_model_sessions("blind_signature_attacker_unblinds.vp", 1, "c1");
}
#[test]
fn test_aead_failed_decryption_hides_ciphertext() {
	run_model("aead_failed_decryption_hides_ciphertext.vp", "c0");
	run_model_sessions("aead_failed_decryption_hides_ciphertext.vp", 1, "c0");
}
#[test]
fn test_unlink_forced_equality() {
	run_model("unlink_forced_equality.vp", "u1");
	run_model_sessions("unlink_forced_equality.vp", 1, "u1");
	run_model("unlink_forced_equality_two_keys.vp", "u0");
	run_model_sessions("unlink_forced_equality_two_keys.vp", 1, "u0");
	run_model("unlink_forced_equality_forgeable.vp", "u1");
	run_model_sessions("unlink_forced_equality_forgeable.vp", 1, "u1");
	run_model("unlink_forced_equality_two_keys_forgeable.vp", "u0");
	run_model_sessions("unlink_forced_equality_two_keys_forgeable.vp", 1, "u0");
}
#[test]
fn test_unlink_rfid_mac_tag() {
	run_model("unlink_rfid_mac_tag.vp", "u1");
	run_model_sessions("unlink_rfid_mac_tag.vp", 1, "u1");
	run_model("unlink_rfid_mac_tag_nonce.vp", "u0");
	run_model_sessions("unlink_rfid_mac_tag_nonce.vp", 1, "u0");
}
#[test]
fn test_relay_guard_transitive() {
	run_model("relay_guard_transitive.vp", "a1a1f1");
	run_model_sessions("relay_guard_transitive.vp", 1, "a1a1f1");
}
#[test]
fn test_scenario_corrupt_by_wire() {
	run_model("scenario_corrupt_by_wire.vp", "c0");
	run_model_sessions("scenario_corrupt_by_wire.vp", 1, "c0");
}
#[test]
fn test_scenario_corrupt_by_leaked_wrapped_key() {
	run_model("scenario_corrupt_by_leaked_wrapped_key.vp", "c0");
	run_model_sessions("scenario_corrupt_by_leaked_wrapped_key.vp", 1, "c0");
}
#[test]
fn test_scenario_corrupt_by_wrapped_key_on_wire() {
	run_model("scenario_corrupt_by_wrapped_key_on_wire.vp", "c0");
	run_model_sessions("scenario_corrupt_by_wrapped_key_on_wire.vp", 1, "c0");
}
#[test]
fn test_scenario_corrupt_by_opaque_wrapped_key() {
	run_model("scenario_corrupt_by_opaque_wrapped_key.vp", "c1");
	run_model_sessions("scenario_corrupt_by_opaque_wrapped_key.vp", 1, "c1");
}
#[test]
fn test_scenario_corrupt_by_derived_key_on_wire() {
	run_model("scenario_corrupt_by_derived_key_on_wire.vp", "c0");
	run_model_sessions("scenario_corrupt_by_derived_key_on_wire.vp", 1, "c0");
}
#[test]
fn test_scenario_corrupt_by_bound_key_on_wire() {
	run_model("scenario_corrupt_by_bound_key_on_wire.vp", "c0");
	run_model_sessions("scenario_corrupt_by_bound_key_on_wire.vp", 1, "c0");
}
#[test]
fn test_scenario_corrupt_by_bound_key_late() {
	run_model("scenario_corrupt_by_bound_key_late.vp", "c1");
	run_model_sessions("scenario_corrupt_by_bound_key_late.vp", 1, "c1");
}
#[test]
fn test_scenario_corrupt_by_public_constant() {
	run_model("scenario_corrupt_by_public_constant.vp", "c0");
	run_model_sessions("scenario_corrupt_by_public_constant.vp", 1, "c0");
}
#[test]
fn test_scenario_corrupt_by_public_constant_only() {
	run_model("scenario_corrupt_by_public_constant_only.vp", "c1");
	run_model_sessions("scenario_corrupt_by_public_constant_only.vp", 1, "c1");
}
#[test]
fn test_scenario_corrupt_by_recomposed_shares() {
	run_model("scenario_corrupt_by_recomposed_shares.vp", "c0");
	run_model_sessions("scenario_corrupt_by_recomposed_shares.vp", 1, "c0");
}
#[test]
fn test_scenario_corrupt_by_recomposed_shares_late() {
	run_model("scenario_corrupt_by_recomposed_shares_late.vp", "c1");
	run_model_sessions("scenario_corrupt_by_recomposed_shares_late.vp", 1, "c1");
}
#[test]
fn test_scenario_corrupt_by_derivation() {
	run_model("scenario_corrupt_by_derivation.vp", "c0");
	run_model_sessions("scenario_corrupt_by_derivation.vp", 1, "c0");
}
#[test]
fn test_gate_taint_by_provenance() {
	run_model("gate_taint_by_provenance.vp", "a1");
	run_model_sessions("gate_taint_by_provenance.vp", 1, "a1");
}

#[test]
fn test_threshold_sign() {
	run_model("threshold_sign.vp", "c0c0a1");
	run_model_sessions("threshold_sign.vp", 1, "c0c0a1");
	for sessions in [1, 2] {
		run_model_sessions("threshold_sign_sealed_partials.vp", sessions, "c0c0a0");
	}
}

#[test]
fn test_threshold_sign_leaked_nonce() {
	run_model("threshold_sign_leaked_nonce.vp", "c0c1a1");
	run_model_sessions("threshold_sign_leaked_nonce.vp", 1, "c0c1a1");
}

#[test]
fn test_threshold_sign_rogue_coordinator() {
	run_model("threshold_sign_rogue_coordinator.vp", "c0c0a1");
	run_model_sessions("threshold_sign_rogue_coordinator.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_guarded_commitments() {
	run_model("threshold_sign_guarded_commitments.vp", "c0c0a1");
	run_model_sessions("threshold_sign_guarded_commitments.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_leaked_share_and_oracle() {
	run_model("threshold_sign_leaked_share_and_oracle.vp", "c0c0a1");
	run_model_sessions("threshold_sign_leaked_share_and_oracle.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_leaked_share_holds() {
	run_model("threshold_sign_leaked_share_holds.vp", "c0c0a1");
	run_model_sessions("threshold_sign_leaked_share_holds.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_forgeable_partial() {
	run_model("threshold_sign_forgeable_partial.vp", "c0c0a1");
	run_model_sessions("threshold_sign_forgeable_partial.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_forgeable_absent() {
	run_model("threshold_sign_forgeable_absent.vp", "c0c0a1");
	run_model_sessions("threshold_sign_forgeable_absent.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_nonce_reuse_sessions() {
	run_model("threshold_sign_nonce_reuse_sessions.vp", "c0c1a1");
	run_model_sessions("threshold_sign_nonce_reuse_sessions.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_nonce_reuse() {
	run_model("threshold_sign_nonce_reuse.vp", "c0c1");
}

#[test]
fn test_threshold_sign_fresh_nonces() {
	run_model("threshold_sign_fresh_nonces.vp", "c0c0");
}

#[test]
fn test_threshold_sign_three_of_five() {
	run_model("threshold_sign_three_of_five.vp", "c0c0a1");
	run_model_sessions("threshold_sign_three_of_five.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_three_of_five_two_oracles() {
	run_model("threshold_sign_three_of_five_two_oracles.vp", "c0c0a1");
	run_model_sessions("threshold_sign_three_of_five_two_oracles.vp", 1, "c0c0a1");
}

#[test]
fn test_threshold_sign_three_of_five_two_oracles_hold() {
	run_model("threshold_sign_three_of_five_two_oracles_hold.vp", "c0c0a1");
	run_model_sessions(
		"threshold_sign_three_of_five_two_oracles_hold.vp",
		1,
		"c0c0a1",
	);
}

#[test]
fn test_threshold_join_agreement() {
	run_model("threshold_join_agreement.vp", "e0e0e1e1");
}

#[test]
fn test_threshold_group_key_from_shares() {
	run_model("threshold_group_key_from_shares.vp", "c1c0");
}

#[test]
fn test_threshold_eight_of_ten() {
	run_model("threshold_eight_of_ten.vp", "c0c1");
}

#[test]
fn test_threshold_thresholds_are_distinct() {
	run_model("threshold_thresholds_are_distinct.vp", "e1e1");
}

#[test]
fn test_err_threshold_above_shares() {
	run_model_err("err_threshold_above_shares.vp", "needs at least 4 shares");
}

#[test]
fn test_err_threshold_one() {
	run_model_err("err_threshold_one.vp", "makes every share the secret");
}

#[test]
fn test_err_threshold_missing() {
	run_model_err("err_threshold_missing.vp", "needs a threshold");
}

#[test]
fn test_err_threshold_on_hash() {
	run_model_err("err_threshold_on_hash.vp", "takes no threshold");
}

#[test]
fn test_err_threshold_twice() {
	run_model_err("err_threshold_twice.vp", "declared twice");
}

#[test]
fn test_err_shamir_renamed() {
	run_model_err("err_shamir_renamed.vp", "THRESHOLD_SPLIT");
}
#[test]
fn test_phase_second_delivery() {
	run_model("phase_second_delivery.vp", "a1a1");
	run_model_sessions("phase_second_delivery.vp", 1, "a0a1");
}
#[test]
fn test_phase_second_delivery_later_leak() {
	run_model("phase_second_delivery_later_leak.vp", "a1a1");
	run_model_sessions("phase_second_delivery_later_leak.vp", 1, "a0a0");
}
#[test]
fn test_phase_relay_guarded_delivery() {
	run_model("phase_relay_guarded_delivery.vp", "a1a0");
	run_model_sessions("phase_relay_guarded_delivery.vp", 1, "a0a0");
}
#[test]
fn test_equivalence_starved_by_foreign_halt() {
	run_model("equivalence_starved_by_foreign_halt.vp", "e1");
	run_model_sessions("equivalence_starved_by_foreign_halt.vp", 1, "e0");
}
#[test]
fn test_unlink_forced_origin_derived() {
	run_model("unlink_forced_origin_derived.vp", "u0");
	run_model_sessions("unlink_forced_origin_derived.vp", 1, "u0");
}
#[test]
fn test_unlink_public_identifier() {
	run_model("unlink_public_identifier.vp", "u0u0");
}
#[test]
fn test_unlink_recognized_nested_message() {
	run_model("unlink_recognized_nested_message.vp", "u1");
	run_model_sessions("unlink_recognized_nested_message.vp", 1, "u1");
}
#[test]
fn test_relay_guarded_replay_open_hop() {
	run_model("relay_guarded_replay_open_hop.vp", "a1a0");
	run_model_sessions("relay_guarded_replay_open_hop.vp", 1, "a1a0");
}
#[test]
fn test_duplicate_acceptance_partial_guarded_forward() {
	run_model("duplicate_acceptance_partial_guarded_forward.vp", "a1");
	run_model_sessions("duplicate_acceptance_partial_guarded_forward.vp", 1, "a0");
}
#[test]
fn test_relay_guarded_replay_misses_upstream_duplicate() {
	run_model(
		"relay_guarded_replay_misses_upstream_duplicate.vp",
		"a1a0a0",
	);
	run_model_sessions(
		"relay_guarded_replay_misses_upstream_duplicate.vp",
		1,
		"a0a0a0",
	);
}
#[test]
fn test_unlink_sealed_carrier_not_observed() {
	run_model("unlink_sealed_carrier_not_observed.vp", "u0");
	run_model_sessions("unlink_sealed_carrier_not_observed.vp", 1, "u0");
}
#[test]
fn test_unlink_sealed_carrier_opened() {
	run_model("unlink_sealed_carrier_opened.vp", "u1");
	run_model_sessions("unlink_sealed_carrier_opened.vp", 1, "u1");
}
#[test]
fn test_cap_forgeable_is_not_a_reuse_pair() {
	run_model("cap_forgeable_is_not_a_reuse_pair.vp", "c0a1");
	run_model_sessions("cap_forgeable_is_not_a_reuse_pair.vp", 1, "c0a1");
}
#[test]
fn test_a_minted_copy_of_an_unsent_term_is_no_reuse_member() {
	for sessions in [1, 2] {
		run_model_sessions("cap_forgeable_unsent_reuse_member.vp", sessions, "c0");
		run_model_sessions("cap_forgeable_sent_reuse_member.vp", sessions, "c1");
		run_model_sessions(
			"threshold_sign_forged_unsent_reuse_member.vp",
			sessions,
			"c0",
		);
		run_model_sessions("threshold_sign_forged_sent_reuse_member.vp", sessions, "c1");
	}
}
#[test]
fn test_threshold_combine_own_partials() {
	for sessions in [1, 2] {
		run_model_sessions("threshold_combine_own_partials.vp", sessions, "c1c1");
		run_model_sessions("threshold_combine_own_partials_short.vp", sessions, "c0c0");
	}
}
#[test]
fn test_narrate_cycle_through_genuine_partial() {
	for sessions in [1, 2] {
		run_model_sessions("narrate_cycle_through_genuine_partial.vp", sessions, "c1c1");
	}
}
#[test]
fn test_cap_forgeable_guard_never_adds_an_attack() {
	run_model("cap_forgeable_guard_never_adds_an_attack.vp", "c0");
	run_model_sessions("cap_forgeable_guard_never_adds_an_attack.vp", 1, "c0");
}
#[test]
fn test_threshold_sign_forged_partial_keeps_share() {
	run_model("threshold_sign_forged_partial_keeps_share.vp", "c0c1");
	run_model_sessions("threshold_sign_forged_partial_keeps_share.vp", 1, "c0c1");
}
#[test]
fn test_threshold_sign_forgeable_is_not_a_reuse() {
	run_model("threshold_sign_forgeable_is_not_a_reuse.vp", "c1c0");
	run_model_sessions("threshold_sign_forgeable_is_not_a_reuse.vp", 1, "c1c0");
}
#[test]
fn test_cap_forgeable_keeps_a_real_reuse() {
	run_model("cap_forgeable_keeps_a_real_reuse.vp", "c1");
	run_model_sessions("cap_forgeable_keeps_a_real_reuse.vp", 1, "c1");
}
#[test]
fn test_forged_bundle_from_held_terms() {
	run_model("forged_bundle_from_held_terms.vp", "c1");
	run_model_sessions("forged_bundle_from_held_terms.vp", 1, "c1");
}
#[test]
fn test_scenario_binding_is_not_a_forgery() {
	run_model("scenario_binding_is_not_a_forgery.vp", "a0");
	run_model_sessions("scenario_binding_is_not_a_forgery.vp", 1, "a0");
}
#[test]
fn a_query_is_read_in_the_scenario_copy_that_makes_it_sane() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_query_each_entry.vp", sessions, "a0a1");
		run_model_sessions("scenario_query_each_entry_reversed.vp", sessions, "a0a1");
		for expected in [
			"Alice receives `gd` but never uses it",
			" --> scenario_query_no_entry.vp:51:33\n",
		] {
			run_model_sessions_err("scenario_query_no_entry.vp", sessions, expected);
		}
	}
}
#[test]
fn auto_queries_ask_the_same_of_a_model_whatever_the_order_of_its_scenarios() {
	for sessions in [1, 2] {
		let asked = |model: &str| {
			let (results, code) =
				crate::verify::verify_auto_queries(&format!("examples/test/{model}"), sessions)
					.unwrap_or_else(|e| panic!("{model} at {sessions}: {e}"));
			let queries: Vec<String> = results.iter().map(|r| r.query.to_string()).collect();
			(queries, code)
		};
		let (queries, code) = asked("scenario_query_each_entry.vp");
		assert_eq!(
			queries[3..5],
			[
				"authentication? Bob -> Alice: gb",
				"authentication? Carol -> Alice: gc"
			],
			"each key is used under one scenario only, and both are asked about"
		);
		assert_eq!(code, "c0c0c1a0a1a1f1f1f1", "at {sessions}");
		assert_eq!(
			asked("scenario_query_each_entry_reversed.vp"),
			(queries, code),
			"at {sessions}"
		);
	}
}
#[test]
fn a_scenario_entry_binds_its_targets_at_once() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_binding_swap.vp", sessions, "c1c0");
		run_model_sessions("scenario_binding_chain.vp", sessions, "c0c1");
	}
}
#[test]
fn test_scenario_identity_binding_keeps_the_error() {
	run_model_err(
		"scenario_identity_binding_keeps_the_error.vp",
		"this check fails in the honest run",
	);
}
#[test]
fn a_private_binding_is_compromised_only_as_a_whole() {
	for sessions in [1, 2] {
		for (model, code) in [
			("scenario_private_binding_nested_key.vp", "c0c1"),
			("scenario_private_binding_nested_key_nil.vp", "c0c1"),
			("scenario_private_binding_nested_key_unopened.vp", "c0c0"),
			("scenario_private_binding_whole_key_leaked.vp", "c1c0"),
		] {
			run_model_sessions(model, sessions, code);
		}
	}
}

#[test]
fn a_shared_scenario_binding_is_dated_without_unfolding_it() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_binding_shared_chain.vp", sessions, "c0");
	}
}

#[test]
fn a_failed_honest_check_is_reported_in_the_size_of_its_source() {
	for sessions in [1, 2] {
		for (model, expected) in [
			(
				"err_honest_check_shared_chain.vp",
				"`ASSERT(HASH(x19, x19), nil)?` is checked",
			),
			("err_split_shared_chain.vp", "`pair` packs 2 fields"),
		] {
			let path = format!("examples/test/{model}");
			let source = std::fs::read_to_string(&path).expect("reads the model");
			let error = crate::verify::verify_with_sessions(&path, sessions)
				.expect_err("a failed honest check is a model error")
				.to_string();
			assert!(error.contains(expected), "{model}: {error}");
			assert!(
				error.len() < source.len(),
				"{model}: a diagnostic of {} bytes for a model of {}",
				error.len(),
				source.len()
			);
		}
		run_model_sessions("honest_check_shared_chain.vp", sessions, "c0");
	}
}

#[test]
fn test_scenario_corrupt_needs_every_ingredient() {
	run_model("scenario_corrupt_needs_every_ingredient.vp", "c1");
	run_model_sessions("scenario_corrupt_needs_every_ingredient.vp", 1, "c1");
}
#[test]
fn test_scenario_corrupt_by_certified_key() {
	run_model("scenario_corrupt_by_certified_key.vp", "c0");
	run_model_sessions("scenario_corrupt_by_certified_key.vp", 1, "c0");
}

#[test]
fn test_solver_memo_preserves_oracle_bindings() {
	for (model, code) in [
		("solver_memo_oracle_bindings.vp", "c1"),
		("solver_memo_guarded_oracle.vp", "c0"),
	] {
		run_model(model, code);
		run_model_sessions(model, 1, code);
	}
}

#[test]
fn test_solver_dh_checked_alternatives() {
	run_model("solver_dh_checked_alternative.vp", "c1");
	run_model_sessions("solver_dh_checked_alternative.vp", 1, "c1");
	run_model("solver_dh_checked_ordered.vp", "c0");
	run_model_sessions("solver_dh_checked_ordered.vp", 1, "c0");
}

#[test]
fn test_solver_dh_backtracking() {
	for (model, code) in [
		("solver_dh_backtracking.vp", "c1"),
		("solver_dh_guarded_oracle.vp", "c0"),
	] {
		run_model(model, code);
		run_model_sessions(model, 1, code);
	}
}

#[test]
fn test_unlinkability_requires_an_executable_check() {
	for (model, code) in [
		("unlink_kem_secret_projection.vp", "u0c0"),
		("unlink_aead_missing_inputs.vp", "u0u0c0c1"),
		("unlink_aead_complete_inputs.vp", "u1u1c1c1"),
		("unlink_signature_missing_messages.vp", "u0c0"),
		("unlink_ring_missing_members.vp", "u0"),
		("unlink_ring_complete_members.vp", "u1"),
		("unlink_kem_leaked_private_key.vp", "u1c1"),
	] {
		run_model(model, code);
		run_model_sessions(model, 1, code);
	}
}

#[test]
fn test_unlinkability_observes_only_extracted_values() {
	for (model, code) in [
		("unlink_kem_carried_output.vp", "u1c1"),
		("unlink_kem_sealed_output.vp", "u0c0"),
		("unlink_weak_carrier.vp", "u1c1"),
		("unlink_keys_not_carried.vp", "u0u1"),
	] {
		run_model(model, code);
		run_model_sessions(model, 1, code);
	}
}

#[test]
fn test_shared_transcript_usage() {
	run_model("shared_transcript_usage.vp", "a0");
	run_model_sessions("shared_transcript_usage.vp", 1, "a0");
}

#[test]
fn test_aead_reuse_public_payloads() {
	run_model("aead_reuse_public_payloads.vp", "c1c0c0");
	run_model_sessions("aead_reuse_public_payloads.vp", 1, "c1c0c0");
	run_model("aead_distinct_public_payloads.vp", "c0c0c0");
	run_model_sessions("aead_distinct_public_payloads.vp", 1, "c0c0c0");
}

#[test]
fn test_shared_transcript_metadata() {
	run_model("shared_transcript_metadata.vp", "c0f0");
	run_model_sessions("shared_transcript_metadata.vp", 1, "c0f0");
}

#[test]
fn test_shared_transcript_search() {
	run_model("shared_transcript_search.vp", "c0");
	run_model_sessions("shared_transcript_search.vp", 1, "c0");
}

#[test]
fn test_shared_transcript_replay() {
	run_model("shared_transcript_replay.vp", "c0");
	run_model_sessions("shared_transcript_replay.vp", 1, "c0");
}

#[test]
fn test_causal_derived_unblind() {
	run_model_sessions("causal_derived_unblind.vp", 1, "a0");
	run_model("causal_derived_unblind.vp", "a1");
	run_model_sessions("causal_derived_unblind_early.vp", 1, "a1");
	run_model("causal_derived_unblind_early.vp", "a1");
}

#[test]
fn test_causal_oracle_cycle() {
	for (model, sessions, expected) in [
		("causal_oracle_cycle.vp", 1, "c1c1c0"),
		("causal_oracle_cycle.vp", 2, "c1c1c1"),
		("causal_oracle_cycle_early.vp", 1, "c1c1c1"),
		("causal_oracle_cycle_early.vp", 2, "c1c1c1"),
	] {
		run_model_sessions(model, sessions, expected);
	}
}

#[test]
fn test_nested_nonce_reuse_disclosures() {
	for model in [
		"solver_dh_nested_reuse_opens_key.vp",
		"solver_dh_nested_reuse_opens_nonce.vp",
	] {
		run_model(model, "c1");
		run_model_sessions(model, 1, "c1");
	}
}

#[test]
fn test_solver_preserves_causally_valid_commutative_alternatives() {
	for (model, code) in [
		("solver_dh_causal_alternative.vp", "c1"),
		("solver_dh_causal_guarded.vp", "c0"),
		("solver_dh_wrapped_causal_alternative.vp", "c1"),
		("solver_dh_nested_causal_alternative.vp", "c1"),
		("solver_dh_nested_causal_guarded.vp", "c0"),
		("solver_dh_nested_causal_nonce_hidden.vp", "c0"),
		("solver_dh_bundled_causal_alternative.vp", "c1"),
		("solver_dh_sealed_causal_alternative.vp", "c0"),
	] {
		run_model(model, code);
		run_model_sessions(model, 1, code);
	}
}

#[test]
fn test_unlinkability_observes_nonce_reuse_disclosures() {
	for (model, code) in [
		("unlink_reused_carrier.vp", "u1c1"),
		("unlink_distinct_nonce_carrier.vp", "u0c0"),
	] {
		run_model(model, code);
		run_model_sessions(model, 1, code);
	}
}

#[test]
fn test_threshold_subset_search() {
	run_model("threshold_subset_search.vp", "a0");
	run_model_sessions("threshold_subset_search.vp", 1, "a0");
}

#[test]
fn test_hkdf_salt_substitution() {
	run_model("hkdf_salt_substitution.vp", "c0a1");
	run_model_sessions("hkdf_salt_substitution.vp", 1, "c0a1");
}

#[test]
fn test_hkdf_salt_domain_separation() {
	run_model("hkdf_salt_domain_separation.vp", "c0a1");
	run_model_sessions("hkdf_salt_domain_separation.vp", 1, "c0a0");
}

#[test]
fn test_nested_attested_release() {
	run_model("nested_attested_release.vp", "c0");
	run_model_sessions("nested_attested_release.vp", 1, "c0");
}

#[test]
fn test_nested_attested_release_unsigned() {
	run_model("nested_attested_release_unsigned.vp", "c1");
	run_model_sessions("nested_attested_release_unsigned.vp", 1, "c1");
}

#[test]
fn test_search_derived_three_oracles() {
	for sessions in [1, 2] {
		run_model_sessions("search_derived_three_oracles.vp", sessions, "c1");
		run_model_sessions("search_derived_three_oracles_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_search_source_alternative() {
	run_model_sessions("search_source_alternative.vp", 1, "c1");
	run_model("search_source_alternative.vp", "c1");
}

#[test]
fn test_search_source_alternative_guarded() {
	run_model_sessions("search_source_alternative_guarded.vp", 1, "c0");
	run_model("search_source_alternative_guarded.vp", "c1");
}

#[test]
fn test_search_inert_recipient() {
	run_model_sessions("search_inert_recipient.vp", 1, "a0");
	run_model_sessions("search_inert_recipient.vp", 2, "a1");
	run_model_sessions("search_inert_recipient_private_nfc.vp", 1, "a0");
}

#[test]
fn test_search_merge_relayed_source() {
	for sessions in [1, 2] {
		run_model_sessions("search_merge_relayed_source.vp", sessions, "c1");
		run_model_sessions("search_merge_relayed_source_guarded.vp", sessions, "c1");
	}
	run_model_sessions("search_merge_relayed_source_one_tagger.vp", 1, "c0");
	run_model_sessions("search_merge_relayed_source_one_tagger.vp", 2, "c1");
}

#[test]
fn test_solver_mac_then_tuple() {
	run_model_sessions("solver_mac_then_tuple.vp", 1, "a1");
	run_model("solver_mac_then_tuple.vp", "a1");
}

#[test]
fn test_solver_mac_then_tuple_private() {
	run_model_sessions("solver_mac_then_tuple_private.vp", 1, "a0");
	run_model("solver_mac_then_tuple_private.vp", "a1");
}

#[test]
fn test_solver_oracle_constructed_goal() {
	run_model_sessions("solver_oracle_constructed_goal.vp", 1, "a1");
	run_model("solver_oracle_constructed_goal.vp", "a1");
}

#[test]
fn test_solver_oracle_constructed_goal_guarded() {
	run_model_sessions("solver_oracle_constructed_goal_guarded.vp", 1, "a0");
	run_model("solver_oracle_constructed_goal_guarded.vp", "a1");
}

#[test]
fn test_solver_rewrite_matching() {
	for sessions in [1, 2] {
		run_model_sessions("solver_rewrite_matching.vp", sessions, "c1");
		run_model_sessions("solver_rewrite_matching_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_weak_oracle() {
	for sessions in [1, 2] {
		run_model_sessions("solver_weak_oracle.vp", sessions, "c1");
		run_model_sessions("solver_weak_oracle_strong.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_threshold_key_alignment() {
	for sessions in [1, 2] {
		run_model_sessions("solver_threshold_key_alignment.vp", sessions, "c1");
		run_model_sessions("solver_threshold_key_alignment_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_nested_commutative_inversion() {
	for sessions in [1, 2] {
		run_model_sessions("solver_nested_commutative_inversion.vp", sessions, "c1");
		run_model_sessions("solver_nested_commutative_unshaped.vp", sessions, "c1");
		run_model_sessions("solver_nested_commutative_guarded.vp", sessions, "c0");
		run_model_sessions("solver_nested_commutative_ordered.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_unblind_bindings() {
	for sessions in [1, 2] {
		run_model_sessions("solver_unblind_bindings.vp", sessions, "c1");
		run_model_sessions("solver_unblind_bindings_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_weak_oracles_respect_the_annotated_smp_delivery() {
	let source = std::fs::read_to_string("examples/messaging/simplex_smp.vp").unwrap();
	for delivery in ["rmsg1", "rmsg2"] {
		let weakened = source.replace(
			&format!("{delivery} = AEAD_ENC("),
			&format!("{delivery} = AEAD_ENC[weak]("),
		);
		assert_ne!(weakened, source);
		let model = crate::syntax::parser::parse_string("weak-delivery.vp", &weakened).unwrap();
		let results = crate::verify::analyze_sessions(&model, 1)
			.unwrap()
			.results_get();
		assert_eq!(
			results.iter().map(|r| r.resolved).collect::<Vec<_>>(),
			vec![false, false, true, false],
			"{delivery}"
		);
	}
}

#[test]
fn test_rewrite_goals_with_an_unguarded_pqdr_key() {
	let source = std::fs::read_to_string("examples/messaging/simplex_pqdr.vp").unwrap();
	let unguarded = source.replace("[ekb]", "ekb");
	assert_ne!(unguarded, source);
	let model = crate::syntax::parser::parse_string("pqdr-open-key.vp", &unguarded).unwrap();
	let results = crate::verify::analyze_sessions(&model, 1)
		.unwrap()
		.results_get();
	assert_eq!(
		crate::verify::VerifyResult::results_code(&results),
		"c1c0c0a0a0a0e0"
	);
}

#[test]
fn test_solver_dh_unshaped_causal_alternative() {
	for sessions in [1, 2] {
		run_model_sessions("solver_dh_unshaped_causal_alternative.vp", sessions, "c1");
		run_model_sessions("solver_dh_unshaped_causal_guarded.vp", sessions, "c0");
		run_model_sessions("solver_dh_unshaped_causal_sealed.vp", sessions, "c0");
	}
}

#[test]
fn test_shared_transcript_bypass() {
	for sessions in [1, 2] {
		run_model_sessions("shared_transcript_bypass.vp", sessions, "c0");
	}
}

#[test]
fn test_cap_malleable_deduction() {
	for sessions in [1, 2] {
		run_model_sessions("cap_malleable_deduction.vp", sessions, "c1c1c0");
		run_model_sessions("cap_malleable_deduction_absent.vp", sessions, "c0c0c0");
		run_model_sessions("cap_malleable_deduction_unheld.vp", sessions, "c0c0c0");
	}
}

#[test]
fn test_cap_malleable_causal_source() {
	for sessions in [1, 2] {
		run_model_sessions(
			"cap_malleable_causal_source.vp",
			sessions,
			if sessions == 1 { "a0a1" } else { "a1a1" },
		);
		run_model_sessions("cap_malleable_early_source.vp", sessions, "a1a1");
	}
}

#[test]
fn test_woo_lam_parallel_role() {
	run_model("woo_lam_parallel_role.vp", "a1");
	run_model_sessions("woo_lam_parallel_role.vp", 1, "a1");
}

#[test]
fn test_signed_encapsulation_to_an_unauthenticated_key() {
	for sessions in [1, 2] {
		run_model_sessions("kem_signed_unauthenticated_ek.vp", sessions, "c1c0");
		run_model_sessions("pke_signed_unauthenticated_ek.vp", sessions, "c1c0");
	}
}

#[test]
fn test_key_substitution_survives_a_public_psk() {
	for sessions in [1, 2] {
		run_model_sessions("auth_key_substitution_private_psk.vp", sessions, "c0c0a1");
		run_model_sessions("auth_key_substitution_public_psk.vp", sessions, "c1c1a1");
	}
}

#[test]
fn test_cap_forgeable_hashed_is_not_a_reuse_pair() {
	for sessions in [1, 2] {
		run_model_sessions(
			"cap_forgeable_hashed_is_not_a_reuse_pair.vp",
			sessions,
			"c0a1",
		);
		run_model_sessions("cap_forgeable_inline_reuse_pair.vp", sessions, "c1a1");
	}
}

#[test]
fn test_auth_use_through_a_relay() {
	for sessions in [1, 2] {
		run_model_sessions("auth_use_through_guarded_relay.vp", sessions, "a1");
		run_model_sessions("auth_use_through_checked_relay.vp", sessions, "a0");
	}
}

#[test]
fn test_scenario_restrictions_follow_each_run() {
	let restriction = "`PUBKEY` cannot take `PUBKEY` as its first argument";
	for sessions in [1, 2] {
		run_model_sessions_err(
			"scenario_restriction_after_corrupt_check.vp",
			sessions,
			restriction,
		);
		run_model_sessions_err("scenario_restriction_reached.vp", sessions, restriction);
		run_model_sessions("scenario_restriction_unreached.vp", sessions, "c0");
	}
}

#[test]
fn test_search_shared_term_depth() {
	for sessions in [1, 2] {
		run_model_sessions("search_shared_term_depth.vp", sessions, "c0");
	}
}

#[test]
fn test_equivalence_unexecuted_assignment() {
	for sessions in [1, 2] {
		run_model_sessions("equivalence_unexecuted_assignment.vp", sessions, "e0");
		run_model_sessions(
			"equivalence_unexecuted_assignment_unchecked.vp",
			sessions,
			"e1",
		);
	}
}

#[test]
fn test_unlink_unexecuted_assignment() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_unexecuted_assignment.vp", sessions, "u0");
		run_model_sessions("unlink_unexecuted_assignment_unchecked.vp", sessions, "u1");
	}
}

#[test]
fn test_unlink_blocked_disclosure() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_blocked_disclosure.vp", sessions, "u0");
		run_model_sessions("unlink_blocked_disclosure_unchecked.vp", sessions, "u1");
	}
}

#[test]
fn test_unlink_origin_late_disclosure() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_origin_late_send.vp", sessions, "c1u1");
		run_model_sessions("unlink_origin_late_absent.vp", sessions, "c1u0");
	}
}

#[test]
fn test_auth_withheld_static_replay() {
	for model in [
		"auth_withheld_static_replay.vp",
		"auth_withheld_static_replay_unchecked.vp",
	] {
		run_model_sessions(model, 1, "a0");
		run_model_sessions(model, 2, "a1");
	}
	for sessions in [1, 2] {
		run_model_sessions("auth_withheld_static_replay_tag_guarded.vp", sessions, "a0");
	}
}

#[test]
fn test_auth_tampered_static_replay() {
	for model in [
		"auth_tampered_static_replay.vp",
		"auth_tampered_static_replay_guarded.vp",
	] {
		run_model_sessions(model, 1, "a0");
		run_model_sessions(model, 2, "a1");
	}
}

#[test]
fn test_order_relay_declared() {
	for model in [
		"order_relay_declared_first.vp",
		"order_relay_declared_later.vp",
	] {
		run_model_sessions(model, 1, "a1");
		run_model_sessions(model, 2, "a1");
	}
}

#[test]
fn test_scenario_corrupt_at_late_check() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_corrupt_at_late_check.vp", sessions, "c0");
		run_model_sessions_err(
			"scenario_corrupt_after_check.vp",
			sessions,
			"this check fails in the honest run",
		);
	}
}

#[test]
fn test_cap_weak_shared_chain_assumption() {
	for sessions in [1, 2] {
		run_model_sessions("cap_weak_shared_chain_assumption.vp", sessions, "c0");
	}
}

#[test]
fn test_phase_claims_after_compromise() {
	for sessions in [1, 2] {
		run_model_sessions("phase_claims_after_compromise.vp", sessions, "f0e0");
		run_model_sessions("phase_claims_before_compromise.vp", sessions, "f1e1");
		run_model_sessions("phase_claims_without_compromise.vp", sessions, "f1e1");
	}
}

#[test]
fn test_sessions_four_run_threshold() {
	for sessions in [1, 2, 3] {
		run_model_sessions("sessions_four_run_threshold.vp", sessions, "c0");
	}
	run_model_sessions("sessions_four_run_threshold.vp", 4, "c1");
}

#[test]
fn test_phase_claim_later_uses() {
	for sessions in [1, 2] {
		run_model_sessions("phase_claim_ignores_later_use.vp", sessions, "f1");
		run_model_sessions("phase_claim_never_reached_use.vp", sessions, "a0");
		run_model_sessions("precondition_later_phase_scenario.vp", sessions, "f1");
	}
	run_model_sessions("phase_claim_later_use_auth.vp", 1, "a0");
	run_model_sessions("phase_claim_later_use_auth.vp", 2, "a1");
}

#[test]
fn test_scenario_corrupt_key_material() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_corrupt_inline_key_dh.vp", sessions, "c0");
		run_model_sessions("scenario_corrupt_bound_key.vp", sessions, "c0");
		run_model_sessions("scenario_corrupt_wrapped_key.vp", sessions, "c0");
	}
}

#[test]
fn test_scenario_corrupt_inline_key_needs_every_ingredient() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_corrupt_inline_key_half_leaked.vp", sessions, "c1");
		run_model_sessions("scenario_corrupt_inline_key_both_leaked.vp", sessions, "c0");
	}
}

#[test]
fn test_scenario_all_corrupt_order() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_all_corrupt_order.vp", sessions, "f1");
	}
}

#[test]
fn test_equivalence_halt_borrowed_order() {
	for sessions in [1, 2] {
		run_model_sessions("equivalence_halt_borrowed_order.vp", sessions, "e1");
		run_model_sessions("equivalence_halt_borrowed_order_swapped.vp", sessions, "e1");
	}
}

#[test]
fn test_broadcast_consistent_replacement() {
	for sessions in [1, 2] {
		run_model_sessions("broadcast_consistent_replacement.vp", sessions, "c1");
		run_model_sessions(
			"broadcast_consistent_replacement_guarded.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn test_oracle_output_hashed() {
	for sessions in [1, 2] {
		run_model_sessions("oracle_output_hashed.vp", sessions, "a1");
		run_model_sessions("oracle_output_hashed_guarded.vp", sessions, "a0");
	}
}

#[test]
fn test_unlink_supplied_witness() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_supplied_witness_only.vp", sessions, "u0");
		run_model_sessions("unlink_supplied_witness_masks.vp", sessions, "u1");
		run_model_sessions("unlink_supplied_wrapped_witness.vp", sessions, "u0");
		run_model_sessions("unlink_supplied_wrapper_late_key.vp", sessions, "u0");
		run_model_sessions("unlink_supplied_wrapper_late_key_tagged.vp", sessions, "u1");
	}
}

#[test]
fn a_held_value_inside_a_rebuild_keeps_only_its_own_ties() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_signed_nested_sibling_share.vp", sessions, "c1u0u1");
		run_model_sessions(
			"unlink_signed_nested_sibling_share_leaked.vp",
			sessions,
			"c1u1u1",
		);
	}
}

#[test]
fn opening_a_tuple_reveals_its_fields() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_tuple_shared_field.vp", sessions, "u1u1");
		run_model_sessions("unlink_tuple_shared_field_public.vp", sessions, "u0");
		run_model_sessions("unlink_tuple_shared_field_supplied.vp", sessions, "u0");
		run_model_sessions("unlink_tuple_shares_recomposed.vp", sessions, "c1u0");
		run_model_sessions("unlink_tuple_key_field.vp", sessions, "u1");
		run_model_sessions("unlink_tuple_key_field_fresh.vp", sessions, "u0");
		run_model_sessions("unlink_tuple_ciphertexts_one_public_key.vp", sessions, "u0");
	}
}

#[test]
fn a_check_follows_a_check() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_check_chain.vp", sessions, "u1");
		run_model_sessions("unlink_check_chain_unverifiable.vp", sessions, "u0");
		run_model_sessions("unlink_check_chain_replayed.vp", sessions, "u0");
	}
}

#[test]
fn every_term_below_a_value_takes_its_own_step() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_opened_mac_key.vp", sessions, "u1");
		run_model_sessions("unlink_opened_mac_key_unleaked.vp", sessions, "u0");
		run_model_sessions("unlink_check_inside_hashed_tuple.vp", sessions, "u1");
		run_model_sessions(
			"unlink_check_inside_hashed_tuple_unsent_key.vp",
			sessions,
			"u0",
		);
	}
}

#[test]
fn what_opening_reveals_is_below_a_value_the_attacker_cannot_rebuild() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_aead_opened_without_data.vp", sessions, "u1");
		run_model_sessions(
			"unlink_aead_opened_without_data_unsent_nonce.vp",
			sessions,
			"u0",
		);
		run_model_sessions("unlink_weak_ciphertext_content.vp", sessions, "u1");
		run_model_sessions("unlink_weak_ciphertext_content_strong.vp", sessions, "u0");
		run_model_sessions("unlink_reuse_opened_content.vp", sessions, "u1");
		run_model_sessions("unlink_reuse_opened_content_fresh_nonce.vp", sessions, "u0");
	}
}

#[test]
fn opened_content_is_recognized_by_what_opening_reveals() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_nested_key_not_content.vp", sessions, "u0");
		run_model_sessions(
			"unlink_nested_key_not_content_recognized.vp",
			sessions,
			"u1u1",
		);
	}
}

#[test]
fn test_unlink_signature_and_its_key() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_signature_and_its_key.vp", sessions, "u1");
		run_model_sessions(
			"unlink_signature_and_its_key_unverifiable.vp",
			sessions,
			"u0",
		);
	}
}

#[test]
fn test_equivalence_held_values_are_compared() {
	for sessions in [1, 2] {
		run_model_sessions("equivalence_borrowed_while_starved.vp", sessions, "e1");
		run_model_sessions("equivalence_knows_creator_halts.vp", sessions, "e1");
	}
}

#[test]
fn test_auth_mac_reflection() {
	run_model_sessions("auth_mac_reflection.vp", 1, "a0");
	run_model("auth_mac_reflection.vp", "a1");
	for sessions in [1, 2] {
		run_model_sessions("auth_mac_reflection_bound.vp", sessions, "a0");
	}
}

#[test]
fn test_relay_origin() {
	for sessions in [1, 2] {
		run_model_sessions("relay_origin_authenticated.vp", sessions, "a0");
		run_model_sessions("relay_origin_other_sender.vp", sessions, "a1");
	}
}

#[test]
fn test_relay_scenario_genuine_replay() {
	run_model_sessions("relay_scenario_genuine_replay.vp", 1, "a0a0");
	run_model("relay_scenario_genuine_replay.vp", "a1a0");
}

#[test]
fn test_freshness_replayed_across_sessions() {
	run_model_sessions("freshness_replayed_across_sessions.vp", 1, "f0a0");
	run_model("freshness_replayed_across_sessions.vp", "f1a1");
	for sessions in [1, 2] {
		run_model_sessions("freshness_bound_to_challenge.vp", sessions, "f0a0");
	}
}

#[test]
fn test_auth_static_tag_replay() {
	run_model_sessions("auth_static_tag_replay.vp", 1, "a0");
	run_model("auth_static_tag_replay.vp", "a1");
	for sessions in [1, 2] {
		run_model_sessions("auth_static_tag_challenge_bound.vp", sessions, "a0");
	}
}

#[test]
fn test_scenario_forward_secrecy() {
	for sessions in [1, 2] {
		run_model_sessions(
			"scenario_forward_secrecy_with_honest_peer.vp",
			sessions,
			"c1",
		);
		run_model_sessions("scenario_forward_secrecy_without_leak.vp", sessions, "c0");
		run_model_sessions("scenario_corrupt_by_observation.vp", sessions, "c0");
	}
}

#[test]
fn test_unchecked_signature_failure() {
	for sessions in [1, 2] {
		run_model_sessions("unchecked_signature_failure.vp", sessions, "c1");
		run_model_sessions("unchecked_signature_failure_checked.vp", sessions, "c0");
	}
}

#[test]
fn test_threshold_join_unblinded() {
	for sessions in [1, 2] {
		run_model_sessions("threshold_join_unblinded.vp", sessions, "c1");
		run_model_sessions("threshold_join_unblinded_sealed.vp", sessions, "c0");
	}
}

#[test]
fn test_threshold_sign_public_aggregation() {
	for sessions in [1, 2] {
		run_model_sessions("threshold_sign_public_aggregation.vp", sessions, "c0c0a1");
	}
}

#[test]
fn test_solver_weak_route_keeps_shaped_key() {
	for sessions in [1, 2] {
		run_model_sessions("solver_weak_route_keeps_shaped_key.vp", sessions, "c1");
		run_model_sessions(
			"solver_weak_route_keeps_shaped_key_guarded.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn test_solver_reflected_request() {
	for sessions in [1, 2] {
		run_model_sessions("solver_reflected_request.vp", sessions, "a1");
	}
}

#[test]
fn test_solver_sealed_share_substitution() {
	for sessions in [1, 2] {
		run_model_sessions("solver_sealed_share_substitution.vp", sessions, "c1");
		run_model_sessions("solver_sealed_share_signed.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_wrapped_key_decomposition() {
	for sessions in [1, 2] {
		run_model_sessions("solver_wrapped_key_decomposition.vp", sessions, "c1");
		run_model_sessions("solver_wrapped_key_guarded.vp", sessions, "c0");
		run_model_sessions("solver_sealed_key_and_nonce.vp", sessions, "c1");
		run_model_sessions("solver_sealed_key_and_nonce_guarded.vp", sessions, "c0");
		run_model_sessions("solver_wrapped_key_oracle.vp", sessions, "c1");
		run_model_sessions("solver_wrapped_key_oracle_leaked_wrap.vp", sessions, "c1");
		run_model_sessions("solver_wrapped_key_oracle_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_ring_member_in_tuple() {
	for sessions in [1, 2] {
		run_model_sessions("solver_ring_member_in_tuple.vp", sessions, "a1");
		run_model_sessions("solver_ring_member_guarded.vp", sessions, "a0");
	}
}

#[test]
fn test_solver_key_slot_type_flaw() {
	for sessions in [1, 2] {
		run_model_sessions("solver_key_slot_type_flaw.vp", sessions, "a1");
		run_model_sessions("solver_key_slot_type_flaw_bound.vp", sessions, "a0");
	}
}

#[test]
fn test_solver_split_prefix_replay() {
	for sessions in [1, 2] {
		run_model_sessions("solver_split_prefix_replay.vp", sessions, "c1");
		run_model_sessions("solver_split_prefix_bound.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_relay_genuine_key() {
	for sessions in [1, 2] {
		run_model_sessions("solver_relay_genuine_key.vp", sessions, "c1");
		run_model_sessions("solver_relay_genuine_key_bound.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_oracle_through_projection() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_through_projection.vp", sessions, "c1");
		run_model_sessions("solver_oracle_through_projection_domain.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_oracle_sealed_relay() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_sealed_relay.vp", sessions, "c1");
		run_model_sessions("solver_oracle_sealed_relay_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_oracle_wire_verification_key() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_wire_verification_key.vp", sessions, "c1");
		run_model_sessions(
			"solver_oracle_wire_verification_key_bound.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn test_solver_reuse_collision_in_tuple() {
	for sessions in [1, 2] {
		run_model_sessions("solver_reuse_collision_in_tuple.vp", sessions, "c1");
		run_model_sessions("solver_reuse_collision_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_search_broadcast_subset() {
	for sessions in [1, 2] {
		run_model_sessions("search_broadcast_subset.vp", sessions, "c1");
		run_model_sessions("search_broadcast_subset_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_search_broadcast_subset_swapped() {
	for sessions in [1, 2] {
		run_model_sessions("search_broadcast_subset_swapped.vp", sessions, "c1");
	}
}

#[test]
fn test_search_supplier_same_input() {
	for sessions in [1, 2] {
		run_model_sessions("search_supplier_same_input.vp", sessions, "a1");
		run_model_sessions("search_supplier_same_input_guarded.vp", sessions, "a0");
	}
}

#[test]
fn test_search_starved_not_stuck() {
	for sessions in [1, 2] {
		run_model_sessions("search_starved_not_stuck.vp", sessions, "a1");
		run_model_sessions("search_starved_not_stuck_guarded.vp", sessions, "a0");
	}
}

#[test]
fn test_search_starved_not_stuck_split() {
	for sessions in [1, 2] {
		run_model_sessions("search_starved_not_stuck_split.vp", sessions, "a1");
		run_model_sessions("search_starved_not_stuck_guarded_split.vp", sessions, "a0");
	}
}

#[test]
fn test_remote_aa_bound_disclosed_signature() {
	for model in [
		"remote_aa_bound_leaked_signature.vp",
		"remote_aa_bound_leaked_signature_unguarded_answer.vp",
		"remote_aa_bound_leaked_signature_unguarded_key.vp",
		"remote_aa_bound_weak_nfc.vp",
		"remote_aa_bound_leaked_nfc_key.vp",
	] {
		run_model_sessions(model, 1, "a0");
		let path = format!("examples/test/{model}");
		let (results, code) = crate::verify::verify_with_sessions(&path, 2).unwrap();
		assert_code(model, Some(2), &results, &code, "a1");
		assert!(
			results[0]
				.steps
				.iter()
				.any(|step| step.kind == crate::verify::StepKind::Derive
					&& step.text.starts_with("Attacker forges ")
					&& step.text.contains("under the key and nonce")),
			"{model}: expected the documented nonce-reuse forgery under the disclosed challenge: {}",
			results[0].summary
		);
	}
	for model in [
		"remote_aa_bound_private_nfc_known_challenge.vp",
		"remote_aa_bound_leaked_signature_unguarded_key_unleaked.vp",
	] {
		run_model_sessions(model, 1, "a0");
		run_model(model, "a0");
	}
}

#[test]
fn test_search_idle_upstream_relay() {
	run_model_sessions("search_idle_upstream_relay.vp", 1, "a1");
	run_model("search_idle_upstream_relay.vp", "a1");
	run_model_sessions("search_idle_with_sibling_replay.vp", 1, "a0");
	run_model("search_idle_with_sibling_replay.vp", "a1");
	for sessions in [1, 2] {
		run_model_sessions("search_idle_upstream_guarded.vp", sessions, "a0");
		run_model_sessions("search_idle_with_sibling_bound.vp", sessions, "a0");
	}
}

#[test]
fn test_search_unlink_two_oracles() {
	for sessions in [1, 2] {
		run_model_sessions("search_unlink_two_oracles.vp", sessions, "u1");
		run_model_sessions("search_unlink_one_oracle.vp", sessions, "u1");
		run_model_sessions("search_unlink_two_oracles_guarded.vp", sessions, "u0");
	}
}

#[test]
fn test_search_fill_rebuilds_message() {
	for sessions in [1, 2] {
		run_model_sessions("search_fill_rebuilds_message.vp", sessions, "a1");
		run_model_sessions("search_fill_rebuilds_private.vp", sessions, "a0");
	}
}

#[test]
fn test_unblind_over_chosen_message() {
	for sessions in [1, 2] {
		run_model_sessions("unblind_over_chosen_message.vp", sessions, "a1");
	}
}

#[test]
fn test_unlink_carrier_field_not_shared() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_carrier_field_not_shared.vp", sessions, "u0");
	}
}

#[test]
fn test_solver_type_flaw_nested_pair() {
	run_model_sessions("solver_type_flaw_nested_pair.vp", 1, "c0");
	run_model("solver_type_flaw_nested_pair.vp", "c1");
	for sessions in [1, 2] {
		run_model_sessions("solver_type_flaw_nested_pair_tagged.vp", sessions, "c0");
		run_model_sessions("search_chain_through_server.vp", sessions, "c1");
		run_model_sessions("search_chain_through_server_labelled.vp", sessions, "c0");
	}
}

#[test]
fn test_closure_forged_then_leaked() {
	for sessions in [1, 2] {
		run_model_sessions("closure_forged_then_leaked.vp", sessions, "a1");
		run_model_sessions("closure_forged_never_leaked.vp", sessions, "a0");
		run_model_sessions("narrate_derived_before_leak.vp", sessions, "a1");
	}
}

#[test]
fn a_trace_narrates_a_disclosure_only_once_it_has_happened() {
	let trace = |model: &str, sessions: u8| {
		let (results, _) =
			crate::verify::verify_with_sessions(&format!("examples/test/{model}"), sessions)
				.expect("verify");
		results[0].summary.clone()
	};
	for sessions in [1, 2] {
		let leaked = trace("closure_forged_then_leaked.vp", sessions);
		let line = |text: &str| leaked.lines().position(|line| line.contains(text));
		let (Some(handed), Some(opened)) = (
			line("Attacker is handed partial by a leaks declaration in Alice."),
			line("Attacker opens partial with"),
		) else {
			panic!(
				"the share comes out of the partial Alice leaked, so the trace must hand it \
				 over before opening it. Narrated: {leaked}"
			);
		};
		assert!(
			handed < opened && !leaked.contains("forges partial"),
			"a partial the attacker forged cannot be opened for its share; only Alice's \
			 leak lets it. Narrated: {leaked}"
		);
		let derived = trace("narrate_derived_before_leak.vp", sessions);
		assert!(
			derived.contains("Attacker opens w with p, obtaining k.")
				&& !derived.contains("is handed k"),
			"Alice leaks k only after Bob accepted the forged tag, so the tag was built from \
			 k as opened out of w. Narrated: {derived}"
		);
	}
}

#[test]
fn test_solver_key_server_reply_key() {
	for sessions in [1, 2] {
		run_model_sessions("solver_key_server_reply_key.vp", sessions, "c1");
		run_model_sessions("solver_key_server_reply_key_guarded.vp", sessions, "c0");
	}
}

#[test]
fn a_trace_hands_over_the_genuine_copy_its_verdict_rests_on() {
	let trace = |model: &str, sessions: u8| {
		let (results, code) =
			crate::verify::verify_with_sessions(&format!("examples/test/{model}"), sessions)
				.expect("verify");
		assert_eq!(code, "c1", "{model} at {sessions}");
		results[0].summary.clone()
	};
	for (model, sessions, sent) in [
		("closure_forged_echo_same_phase_container.vp", 1, "e"),
		("closure_forged_echo_same_phase_container.vp", 2, "e"),
		("closure_forged_echo_causal_container.vp", 2, "e#2"),
		("closure_forged_echo_causal_container_relayed.vp", 2, "e#2"),
	] {
		let narrated = trace(model, sessions);
		let line = |text: &str| narrated.lines().position(|line| line.contains(text));
		let (Some(observed), Some(replaced)) = (
			line(&format!("Attacker observes {sent} on the wire.")),
			line(&format!(
				"Attacker replaces y (sent by Carol to Bob) with {sent}."
			)),
		) else {
			panic!(
				"{model} at {sessions}: Bob is handed Alice's own {sent}, which she sends in \
				 the same phase without needing his reply. Narrated: {narrated}"
			);
		};
		assert!(
			observed < replaced
				&& !narrated.contains("forges")
				&& !narrated.contains("observes y on the wire"),
			"{model} at {sessions}: the share comes out of Alice's own partial, so the trace \
			 must tell neither of a forged one, whichever of the two steps ran first, nor of \
			 Bob's relay of the install as its source. Narrated: {narrated}"
		);
	}
}

#[test]
fn a_trace_explains_an_install_under_the_phase_of_its_receive() {
	let trace = |model: &str, sessions: u8| {
		let (results, code) =
			crate::verify::verify_with_sessions(&format!("examples/test/{model}"), sessions)
				.expect("verify");
		assert_eq!(code, "a1", "{model} at {sessions}");
		results[0].summary.clone()
	};
	let assumed = "Under the declared `forgeable` assumption";
	for sessions in [1, 2] {
		let before = trace("narrate_install_before_capability_onset.vp", sessions);
		assert!(
			before.contains("under the key and nonce shared by e1 and e2")
				&& !before.contains(assumed),
			"Bob receives in phase 0, where the phase-1 assumption is not in force. \
			 Narrated: {before}"
		);
		let after = trace("narrate_install_after_capability_onset.vp", sessions);
		assert!(after.contains(assumed), "Narrated: {after}");
		let genuine = trace(
			"narrate_install_before_capability_onset_genuine.vp",
			sessions,
		);
		assert!(
			genuine.contains("Attacker opens c1 with kleak, obtaining x.")
				&& !genuine.contains("`weak` assumption"),
			"x reaches the attacker in phase 0 through c1; c2 is weak only from phase 1. \
			 Narrated: {genuine}"
		);
	}
}

#[test]
fn test_scenario_corrupt_by_kem_ciphertext() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_corrupt_by_kem_ciphertext.vp", sessions, "c0");
		run_model_sessions("scenario_corrupt_by_kem_ciphertext_all.vp", sessions, "c1");
		run_model_sessions("scenario_corrupt_by_weak_kem.vp", sessions, "c0");
	}
}

#[test]
fn test_cap_weak_executed_term() {
	for sessions in [1, 2] {
		run_model_sessions("cap_weak_executed_term.vp", sessions, "c1");
		run_model_sessions("cap_weak_executed_term_strong.vp", sessions, "c0");
	}
}

#[test]
fn test_cap_executed_terms() {
	for sessions in [1, 2] {
		run_model_sessions("cap_malleable_executed_term.vp", sessions, "c1");
		run_model_sessions("cap_malleable_executed_term_strong.vp", sessions, "c0");
		run_model_sessions("cap_forgeable_executed_secret.vp", sessions, "a1");
		run_model_sessions("cap_forgeable_executed_secret_strong.vp", sessions, "a0");
		run_model_sessions("cap_forgeable_executed_secret_leaked.vp", sessions, "a1");
	}
	run_model_sessions("cap_forgeable_executed_secret_leaked_guarded.vp", 1, "a0");
	run_model_sessions("cap_forgeable_executed_secret_leaked_guarded.vp", 2, "a1");
}

#[test]
fn test_threshold_secret_reveals_no_share() {
	for sessions in [1, 2] {
		run_model_sessions("threshold_secret_reveals_no_share.vp", sessions, "c0");
	}
}

#[test]
fn interpolation_from_the_secret_records_the_share_it_needs() {
	for sessions in [1, 2] {
		run_model_sessions("threshold_interpolation_two_oracles.vp", sessions, "c1");
		run_model_sessions(
			"threshold_interpolation_two_oracles_guarded.vp",
			sessions,
			"c0",
		);
	}
	let (results, _) = crate::verify::verify_with_sessions(
		"examples/test/threshold_interpolation_two_oracles.vp",
		1,
	)
	.expect("verify");
	let trace = results
		.iter()
		.find(|r| r.resolved)
		.map(|r| r.summary.as_str())
		.expect("the confidentiality query on second fails");
	assert!(
		trace.contains("replaces xc") && trace.contains("interpolates second from secret, first"),
		"the secret alone fixes no share, so the trace must show the attacker obtaining \
		 first through Carol and interpolating from both. Narrated: {trace}"
	);
}

#[test]
fn unlinkability_walks_a_shared_term_by_node() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_shared_dag.vp", sessions, "u0");
		run_model_sessions("unlink_shared_dag_equal.vp", sessions, "u1");
	}
}

#[test]
fn test_unlink_weak_executed_term() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_weak_executed_term.vp", sessions, "c1u1");
		run_model_sessions("unlink_weak_executed_term_strong.vp", sessions, "c0u0");
	}
}

#[test]
fn test_cap_forgeable_known_key_links() {
	for sessions in [1, 2] {
		run_model_sessions("cap_forgeable_known_key_links.vp", sessions, "u1");
		run_model_sessions("cap_forgeable_known_key_links_unleaked.vp", sessions, "u0");
	}
}

#[test]
fn test_closure_forged_genuine_route() {
	for sessions in [1, 2] {
		run_model_sessions("closure_forged_genuine_route_early.vp", sessions, "c1");
		run_model_sessions("closure_forged_genuine_route_late.vp", sessions, "c1");
		run_model_sessions("closure_forged_genuine_route_absent.vp", sessions, "c0");
		run_model_sessions("closure_forged_key_opens_itself.vp", sessions, "c0");
		run_model_sessions("closure_forged_key_leaked.vp", sessions, "c1");
		run_model_sessions("closure_forged_reuse_bypass.vp", sessions, "c0");
		run_model_sessions("closure_forged_reuse_genuine.vp", sessions, "c1");
		run_model_sessions("closure_forged_container_rebuilt.vp", sessions, "c1");
		run_model_sessions("closure_forged_container_rebuilt_sealed.vp", sessions, "c0");
		run_model_sessions("closure_forged_cyclic_records.vp", sessions, "c1");
		run_model_sessions("closure_forged_cyclic_records_sealed.vp", sessions, "c0");
	}
}

#[test]
fn test_closure_forged_then_opened_later() {
	for sessions in [1, 2] {
		run_model_sessions("closure_forged_then_opened_later.vp", sessions, "c1");
		run_model_sessions("closure_forged_container_unsent.vp", sessions, "c0");
	}
}

#[test]
fn test_search_selective_drop() {
	run_model_sessions("search_selective_drop.vp", 1, "a0");
	run_model_sessions("search_selective_drop.vp", 2, "a1");
	for sessions in [1, 2] {
		run_model_sessions("search_selective_drop_bound.vp", sessions, "a0");
	}
}

#[test]
fn test_spore_splice_as() {
	for sessions in [1, 2] {
		run_model_sessions("spore_splice_as.vp", sessions, "c0a1");
		run_model_sessions("spore_splice_as_hwang_chen.vp", sessions, "c0a0");
	}
}

#[test]
fn test_scenario_peer_checked_later_send() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_peer_checked_later_send.vp", sessions, "a1");
	}
	run_model_sessions("scenario_peer_checked_after_send.vp", 1, "a0");
	run_model_sessions("scenario_peer_checked_after_send.vp", 2, "a1");
}

#[test]
fn test_scenario_peer_checked_emission() {
	for sessions in [1, 2] {
		run_model_sessions("scenario_peer_checked_emission.vp", sessions, "c0a1");
		run_model_sessions("scenario_peer_checked_emission_named.vp", sessions, "c0a0");
		run_model_sessions("sts_unknown_key_share.vp", sessions, "a1");
		run_model_sessions("sts_unknown_key_share_named.vp", sessions, "a0");
	}
}

#[test]
fn test_spore_x509_three_way() {
	run_model_sessions("spore_x509_three_way.vp", 1, "a0a1");
	run_model_sessions("spore_x509_three_way.vp", 2, "a1a1");
	for sessions in [1, 2] {
		run_model_sessions("spore_x509_three_way_named.vp", sessions, "a0a0");
	}
}

#[test]
fn test_search_fill_split_reply() {
	for sessions in [1, 2] {
		run_model_sessions("search_fill_split_reply.vp", sessions, "a1");
	}
	run_model_sessions("search_fill_split_reply_tagged.vp", 1, "a0");
	run_model_sessions("search_fill_split_reply_tagged.vp", 2, "a1");
}

#[test]
fn test_unlink_weak_oracle_keeps_shaped_key() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_authored_cross_copies_weak.vp", sessions, "u1");
		run_model_sessions(
			"unlink_authored_cross_copies_weak_guarded.vp",
			sessions,
			"u0",
		);
		run_model_sessions("search_unlink_joint_arguments_weak.vp", sessions, "u1");
		run_model_sessions(
			"search_unlink_joint_arguments_weak_guarded.vp",
			sessions,
			"u0",
		);
	}
}

#[test]
fn test_search_unblock_halted_sender() {
	for sessions in [1, 2] {
		run_model_sessions("search_unblock_halted_sender.vp", sessions, "a1");
	}
	run_model_sessions("search_unblock_halted_sender_guarded.vp", 1, "a0");
	run_model_sessions("search_unblock_halted_sender_guarded.vp", 2, "a1");
	for sessions in [1, 2] {
		run_model_sessions("search_unblock_settled_source.vp", sessions, "a1");
	}
	run_model_sessions("search_unblock_settled_source_guarded.vp", 1, "a0");
	run_model_sessions("search_unblock_settled_source_guarded.vp", 2, "a1");
}

#[test]
fn test_unlink_supplied_by_the_queried_values() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_supplied_unrelated_oracle.vp", sessions, "u1");
		run_model_sessions(
			"unlink_supplied_unrelated_oracle_guarded.vp",
			sessions,
			"u0",
		);
		run_model_sessions("unlink_authored_cross_copies.vp", sessions, "u1");
		run_model_sessions("unlink_authored_cross_copies_guarded.vp", sessions, "u0");
		run_model_sessions("search_unlink_joint_arguments.vp", sessions, "u1");
		run_model_sessions("search_unlink_joint_arguments_guarded.vp", sessions, "u0");
	}
}

#[test]
fn test_search_unlink_check_inputs() {
	for sessions in [1, 2] {
		for (model, code) in [
			("search_unlink_check_route.vp", "u1"),
			("search_unlink_check_route_unsent_keys.vp", "u1"),
			("search_unlink_check_route_message_query.vp", "c1u1"),
			("search_unlink_check_route_guarded.vp", "u0"),
			("search_unlink_check_key_oracle.vp", "u1"),
			("search_unlink_check_key_oracle_public_keys.vp", "u1"),
			("search_unlink_check_key_oracle_witness.vp", "c1u1"),
			("search_unlink_check_key_oracle_message_query.vp", "c1u1"),
			("search_unlink_check_key_oracle_guarded.vp", "u0"),
			("search_unlink_check_ring_member.vp", "u1"),
			("search_unlink_check_ring_member_unsent_keys.vp", "u1"),
			("search_unlink_check_ring_member_witness.vp", "c1u1"),
			("search_unlink_check_ring_member_guarded.vp", "u0"),
			("search_unlink_check_inside_tuple.vp", "u1"),
			("search_unlink_check_inside_tuple_message_query.vp", "c1u1"),
			("search_unlink_check_inside_tuple_guarded.vp", "u0"),
			("search_unlink_check_inside_hash.vp", "u1"),
			("search_unlink_check_inside_hash_message_query.vp", "c1u1"),
			("search_unlink_check_inside_hash_guarded.vp", "u0"),
			("search_unlink_check_chain.vp", "u1"),
			("search_unlink_check_chain_guarded.vp", "u0"),
		] {
			run_model_sessions(model, sessions, code);
		}
	}
}

#[test]
fn test_search_unlink_pair_routes() {
	for sessions in [1, 2] {
		run_model_sessions("search_unlink_pair_check_keys.vp", sessions, "u1");
		run_model_sessions("search_unlink_pair_check_keys_guarded.vp", sessions, "u0");
		run_model_sessions("search_unlink_pair_rebuild.vp", sessions, "u1");
		run_model_sessions("search_unlink_pair_rebuild_guarded.vp", sessions, "u0");
	}
}

#[test]
fn test_search_merge_target_context() {
	for sessions in [1, 2] {
		run_model_sessions("search_merge_target_context.vp", sessions, "u0c1");
		run_model_sessions("search_merge_target_context_reversed.vp", sessions, "c1u0");
		run_model_sessions("search_merge_target_context_alone.vp", sessions, "c1");
		run_model_sessions(
			"search_merge_target_context_guarded_key.vp",
			sessions,
			"u0c0",
		);
		run_model_sessions(
			"search_merge_target_context_guarded_ciphertext.vp",
			sessions,
			"u0c0",
		);
	}
}

#[test]
fn test_unlink_relay_echo_not_observed() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_relay_echo_not_observed.vp", sessions, "u0");
		run_model_sessions("unlink_relay_echo_sent.vp", sessions, "u1");
	}
}
#[test]
fn test_a_send_computed_from_an_install_is_no_genuine_disclosure() {
	for sessions in [1, 2] {
		run_model_sessions("closure_forged_echo_container.vp", sessions, "c0");
		run_model_sessions("closure_forged_echo_container_leaked.vp", sessions, "c1");
		run_model_sessions("closure_forged_echo_identity.vp", sessions, "c0");
		run_model_sessions("closure_forged_echo_identity_leaked.vp", sessions, "c1");
		run_model_sessions("cap_forgeable_echoed_reuse_member.vp", sessions, "c0");
		run_model_sessions("unlink_container_echo_not_observed.vp", sessions, "u0");
		run_model_sessions("unlink_container_echo_sent.vp", sessions, "u1");
		run_model_sessions("unlink_opened_fresh_content_echoed.vp", sessions, "u0");
		run_model_sessions("unlink_opened_fresh_content_echoed_sent.vp", sessions, "u1");
	}
}
#[test]
fn test_an_install_is_supplied_at_its_own_receive_or_not_at_all() {
	for sessions in [1, 2] {
		run_model_sessions("closure_forged_echo_late_container.vp", sessions, "c0");
		run_model_sessions(
			"closure_forged_echo_same_phase_container.vp",
			sessions,
			"c1",
		);
		run_model_sessions("cap_forgeable_echoed_reuse_member_late.vp", sessions, "c0");
		run_model_sessions("unlink_opened_fresh_content_echoed_late.vp", sessions, "u0");
		run_model_sessions("unlink_container_echo_laundered.vp", sessions, "u0");
		run_model_sessions("unlink_container_echo_laundered_sent.vp", sessions, "u1");
		run_model_sessions("closure_forged_oracle_output.vp", sessions, "c1");
		run_model_sessions("closure_forged_oracle_output_guarded.vp", sessions, "c0");
		run_model_sessions("closure_forged_oracle_nested_proof.vp", sessions, "c1c1");
	}
	run_model_sessions("closure_forged_echo_causal_container.vp", 1, "c0");
	run_model("closure_forged_echo_causal_container.vp", "c1");
	run_model_sessions("closure_forged_echo_causal_container_relayed.vp", 1, "c0");
	run_model("closure_forged_echo_causal_container_relayed.vp", "c1");
}
#[test]
fn test_a_receiver_variable_is_never_bound_to_itself() {
	for sessions in [1, 2] {
		run_model_sessions("solver_receiver_alias_echo.vp", sessions, "c0");
		run_model_sessions("solver_receiver_alias_sealed_echo.vp", sessions, "c1");
		run_model_sessions("solver_receiver_alias_key_confirmation.vp", sessions, "c0");
	}
}

#[test]
fn test_unlink_cert_key_confirms() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_cert_key_confirms.vp", sessions, "u1");
		run_model_sessions("unlink_cert_key_confirms_pairs.vp", sessions, "u1u1u1");
		run_model_sessions("unlink_cert_key_confirms_unsent_ca.vp", sessions, "u1u0u0");
	}
}

#[test]
fn test_solver_nested_oracle() {
	for sessions in [1, 2] {
		run_model_sessions("solver_nested_oracle.vp", sessions, "c1");
		run_model_sessions("solver_nested_oracle_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_revealed_oracle_sealed() {
	for sessions in [1, 2] {
		run_model_sessions("solver_revealed_oracle_sealed.vp", sessions, "c0");
		run_model_sessions("solver_revealed_oracle_sealed_leaked.vp", sessions, "c1");
	}
}

#[test]
fn test_solver_revealed_oracle_chain() {
	for sessions in [1, 2] {
		run_model_sessions("solver_revealed_oracle_chain_encryption.vp", sessions, "c1");
		run_model_sessions(
			"solver_revealed_oracle_chain_encryption_guarded.vp",
			sessions,
			"c0",
		);
		run_model_sessions("solver_revealed_oracle_chain_decryption.vp", sessions, "c1");
		run_model_sessions(
			"solver_revealed_oracle_chain_decryption_guarded.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn test_solver_revealed_oracle_keyed() {
	for sessions in [1, 2] {
		run_model_sessions("solver_revealed_oracle_keyed_decryption.vp", sessions, "c1");
		run_model_sessions(
			"solver_revealed_oracle_keyed_decryption_guarded.vp",
			sessions,
			"c0",
		);
		run_model_sessions("solver_revealed_oracle_keyed_signature.vp", sessions, "c1");
		run_model_sessions(
			"solver_revealed_oracle_keyed_signature_guarded.vp",
			sessions,
			"c0",
		);
		run_model_sessions("solver_revealed_oracle_keyed_tuple.vp", sessions, "c1");
		run_model_sessions(
			"solver_revealed_oracle_keyed_tuple_guarded.vp",
			sessions,
			"c0",
		);
		run_model_sessions(
			"solver_revealed_oracle_keyed_tuple_leaked.vp",
			sessions,
			"c1",
		);
		run_model_sessions("solver_revealed_oracle_keyed_request.vp", sessions, "c1");
		run_model_sessions(
			"solver_revealed_oracle_keyed_request_guarded.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn test_solver_onion_oracle() {
	for sessions in [1, 2] {
		run_model_sessions("solver_onion_oracle.vp", sessions, "c1");
		run_model_sessions("solver_onion_oracle_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_oracle_input_held_completion() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_input_held_completion.vp", sessions, "a1");
		run_model_sessions(
			"solver_oracle_input_held_completion_guarded.vp",
			sessions,
			"a0",
		);
	}
}

#[test]
fn test_solver_nested_hashed_oracle() {
	for sessions in [1, 2] {
		run_model_sessions("solver_nested_hashed_oracle.vp", sessions, "c1");
		run_model_sessions("solver_nested_hashed_oracle_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_threshold_join_inversion_unguarded_key() {
	for sessions in [1, 2] {
		run_model_sessions(
			"solver_threshold_join_inversion_unguarded_key.vp",
			sessions,
			"a1",
		);
	}
	run_model_sessions(
		"solver_threshold_join_inversion_unguarded_key_one_share.vp",
		1,
		"a0",
	);
	run_model_sessions(
		"solver_threshold_join_inversion_unguarded_key_one_share.vp",
		2,
		"a1",
	);
}

#[test]
fn test_solver_oracle_input_held_completion_leaked_key() {
	for sessions in [1, 2] {
		run_model_sessions(
			"solver_oracle_input_held_completion_leaked_key.vp",
			sessions,
			"a1",
		);
	}
	run_model_sessions(
		"solver_oracle_input_held_completion_leaked_key_guarded.vp",
		1,
		"a0",
	);
	run_model_sessions(
		"solver_oracle_input_held_completion_leaked_key_guarded.vp",
		2,
		"a1",
	);
}

#[test]
fn test_solver_threshold_join_inversion() {
	for sessions in [1, 2] {
		run_model_sessions("solver_threshold_join_inversion.vp", sessions, "a1");
		run_model_sessions(
			"solver_threshold_join_inversion_one_share.vp",
			sessions,
			"a0",
		);
	}
}

#[test]
fn test_solver_oracle_input_honest_field() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_input_honest_field.vp", sessions, "c1");
		run_model_sessions(
			"solver_oracle_input_honest_field_guarded.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn test_solver_threshold_join_honest_partial() {
	for sessions in [1, 2] {
		run_model_sessions("solver_threshold_join_honest_partial.vp", sessions, "a1");
		run_model_sessions(
			"solver_threshold_join_honest_partial_guarded.vp",
			sessions,
			"a0",
		);
	}
}

#[test]
fn test_solver_oracle_input_held_tuple() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_input_held_tuple.vp", sessions, "a1");
		run_model_sessions("solver_oracle_input_held_tuple_nested.vp", sessions, "a1");
		run_model_sessions("solver_oracle_input_held_tuple_guarded.vp", sessions, "a0");
	}
}

#[test]
fn test_solver_oracle_chain_unguarded_link() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_chain_unguarded_link.vp", sessions, "a1");
		run_model_sessions(
			"solver_oracle_chain_unguarded_link_guarded.vp",
			sessions,
			"a0",
		);
	}
}

#[test]
fn test_solver_oracle_input_checked_fields() {
	for sessions in [1, 2] {
		run_model_sessions("solver_oracle_input_signed_field.vp", sessions, "c1");
		run_model_sessions(
			"solver_oracle_input_signed_field_guarded.vp",
			sessions,
			"c0",
		);
		run_model_sessions("solver_oracle_input_decrypted_field.vp", sessions, "c1");
		run_model_sessions(
			"solver_oracle_input_decrypted_field_guarded.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn test_search_holder_unsourced() {
	for sessions in [1, 2] {
		run_model_sessions("search_holder_unsourced.vp", sessions, "c1");
		run_model_sessions("search_holder_unsourced_guarded.vp", sessions, "c0");
		run_model_sessions("search_holder_unsourced_bobguarded.vp", sessions, "c0");
	}
}

#[test]
fn test_search_fresh_leak_source() {
	for sessions in [1, 2] {
		run_model_sessions("search_fresh_leak_source.vp", sessions, "a1");
		run_model_sessions("search_fresh_leak_source_guarded.vp", sessions, "a0");
	}
	run_model_sessions("search_fresh_leak_source_late.vp", 1, "a0");
	run_model_sessions("search_fresh_leak_source_late.vp", 2, "a1");
}

#[test]
fn test_search_earlier_phase_source() {
	for sessions in [1, 2] {
		run_model_sessions("search_earlier_phase_source.vp", sessions, "a1");
		run_model_sessions("search_earlier_phase_source_guarded.vp", sessions, "a0");
		run_model_sessions("search_earlier_phase_source_late.vp", sessions, "a0");
	}
}

#[test]
fn test_search_starved_oracle_repair() {
	for sessions in [1, 2] {
		run_model_sessions("search_starved_oracle_repair.vp", sessions, "a1a1");
		run_model_sessions("search_starved_oracle_repair_split.vp", sessions, "a1a1");
	}
	run_model_sessions("search_starved_oracle_repair_tagged.vp", 1, "a0a1");
	run_model_sessions("search_starved_oracle_repair_tagged.vp", 2, "a1a1");
}

#[test]
fn test_freshness_replay_through_relay() {
	for model in [
		"freshness_replay_through_relay.vp",
		"freshness_replay_through_relay_bundle.vp",
	] {
		run_model_sessions(model, 1, "f0");
		run_model_sessions(model, 2, "f1");
	}
	run_model_sessions("freshness_replay_through_relay_derived.vp", 1, "f0f0");
	run_model_sessions("freshness_replay_through_relay_derived.vp", 2, "f1f1");
	for sessions in [1, 2] {
		run_model_sessions("freshness_replay_through_relay_bound.vp", sessions, "f0");
	}
}

#[test]
fn test_freshness_projected_replay() {
	run_model_sessions("freshness_projected_replay.vp", 1, "f0a0");
	run_model_sessions("freshness_projected_replay.vp", 2, "f1a1");
	for sessions in [1, 2] {
		run_model_sessions("freshness_projected_bound.vp", sessions, "f0a0");
	}
}

#[test]
fn test_solver_kem_shape_before_carrier() {
	for sessions in [1, 2] {
		run_model_sessions("solver_kem_shape_before_carrier.vp", sessions, "c1");
		run_model_sessions("solver_kem_shape_before_carrier_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_solver_unblind_bindings_tuple() {
	for sessions in [1, 2] {
		run_model_sessions("solver_unblind_bindings_tuple.vp", sessions, "c1");
		run_model_sessions("solver_unblind_bindings_tuple_guarded.vp", sessions, "c0");
	}
}

#[test]
fn test_split_tuple_fields_unify_through_projections() {
	for sessions in [1, 2] {
		run_model_sessions("solver_threshold_key_alignment_tuple.vp", sessions, "c1");
		run_model_sessions(
			"solver_threshold_key_alignment_tuple_guarded.vp",
			sessions,
			"c0",
		);
		run_model_sessions("eac_bac_unbound_tuple.vp", sessions, "c1");
		run_model_sessions("eac_bac_unbound_tuple_guarded.vp", sessions, "c0");
		run_model_sessions("ffgg_tuple_guarded.vp", sessions, "c0");
		run_model_sessions(
			"solver_type_flaw_nested_pair_tuple_guarded.vp",
			sessions,
			"c0",
		);
	}
	run_model_sessions("ffgg_tuple.vp", 1, "c0");
	run_model("ffgg_tuple.vp", "c1");
	run_model_sessions("solver_type_flaw_nested_pair_tuple.vp", 1, "c0");
	run_model("solver_type_flaw_nested_pair_tuple.vp", "c1");
}

#[test]
fn test_auth_accept_then_halt() {
	for sessions in [1, 2] {
		run_model_sessions("auth_accept_then_halt.vp", sessions, "a1");
		run_model_sessions("auth_accept_then_halt_later_use.vp", sessions, "a0");
		run_model_sessions("freshness_accept_then_halt.vp", sessions, "f1");
	}
}

#[test]
fn test_search_reroute_third_run() {
	for sessions in [1, 2] {
		run_model_sessions("search_reroute_third_run.vp", sessions, "a1");
		run_model_sessions("search_reroute_third_run_directional.vp", sessions, "a0");
		run_model_sessions("search_reroute_built_value.vp", sessions, "a1");
		run_model_sessions("search_reroute_built_value_directional.vp", sessions, "a0");
	}
}

#[test]
fn test_search_phase_blind_bases() {
	for sessions in [1, 2] {
		run_model_sessions("search_phase_blind_bases.vp", sessions, "a1");
		run_model_sessions("search_phase_blind_bases_guarded.vp", sessions, "a0");
		run_model_sessions("search_fill_phase_blind.vp", sessions, "a1");
		run_model_sessions("search_fill_phase_blind_bound.vp", sessions, "a0");
	}
}

#[test]
fn test_search_idle_senders() {
	for sessions in [1, 2] {
		run_model_sessions("search_idle_senders.vp", sessions, "a0a1");
		run_model_sessions("search_idle_freshness_bound.vp", sessions, "f0");
		run_model_sessions("search_message_replay_bound.vp", sessions, "a0");
		run_model_sessions("search_fill_from_sources_guarded.vp", sessions, "f0");
	}
	run_model_sessions("search_idle_freshness.vp", 1, "f0");
	run_model_sessions("search_idle_freshness.vp", 2, "f1");
	run_model_sessions("search_idle_freshness_guarded.vp", 1, "f0");
	run_model_sessions("search_idle_freshness_guarded.vp", 2, "f1");
	run_model_sessions("search_message_replay.vp", 1, "a0");
	run_model_sessions("search_message_replay.vp", 2, "a1");
	run_model_sessions("search_fill_from_sources.vp", 1, "f0");
	run_model_sessions("search_fill_from_sources.vp", 2, "f1");
}

#[test]
fn test_search_bases_after_own_leak() {
	for sessions in [1, 2] {
		run_model_sessions("search_bases_after_own_leak.vp", sessions, "a1");
	}
	run_model_sessions("search_bases_after_own_leak_guarded.vp", 1, "a0");
	run_model_sessions("search_bases_after_own_leak_guarded.vp", 2, "a1");
}

#[test]
fn test_core_applications_are_constructible() {
	for sessions in [1, 2] {
		run_model_sessions("core_split_unchecked_junk.vp", sessions, "c1");
		run_model_sessions("core_split_checked_junk.vp", sessions, "c0");
		run_model_sessions("core_assert_value_public.vp", sessions, "c1");
		run_model_sessions("core_assert_value_private.vp", sessions, "c0");
		run_model_sessions("core_split_unchecked_junk_auth.vp", sessions, "a1");
		run_model_sessions("core_split_checked_junk_auth.vp", sessions, "a0");
	}
}

#[test]
fn test_search_merge_other_route() {
	for sessions in [1, 2] {
		run_model_sessions("search_merge_other_route.vp", sessions, "c1");
	}
	run_model_sessions("search_merge_other_route_same_oracle.vp", 1, "c0");
	run_model_sessions("search_merge_other_route_same_oracle.vp", 2, "c1");
}

#[test]
fn test_search_bases_other_source() {
	for sessions in [1, 2] {
		run_model_sessions("search_bases_other_source.vp", sessions, "c1");
	}
	run_model_sessions("search_bases_other_source_guarded.vp", 1, "c0");
	run_model_sessions("search_bases_other_source_guarded.vp", 2, "c1");
}

#[test]
fn test_search_merge_unblocked_source() {
	for sessions in [1, 2] {
		run_model_sessions("search_merge_unblocked_source.vp", sessions, "c1");
	}
	run_model_sessions("search_merge_unblocked_source_guarded.vp", 1, "c0");
	run_model_sessions("search_merge_unblocked_source_guarded.vp", 2, "c1");
}

#[test]
fn test_search_combined_secret_forgery() {
	for sessions in [1, 2] {
		run_model_sessions("search_combined_secret_forgery.vp", sessions, "a1");
	}
	run_model_sessions("search_combined_secret_forgery_same_oracle.vp", 1, "a0");
	run_model_sessions("search_combined_secret_forgery_same_oracle.vp", 2, "a1");
}

#[test]
fn test_search_stuck_subterm_source() {
	for sessions in [1, 2] {
		run_model_sessions("search_stuck_subterm_source.vp", sessions, "a1");
	}
	run_model_sessions("search_stuck_subterm_source_guarded.vp", 1, "a0");
	run_model_sessions("search_stuck_subterm_source_guarded.vp", 2, "a1");
}

#[test]
fn test_search_late_disclosure_is_no_source() {
	for sessions in [1, 2] {
		run_model_sessions(
			"search_combined_secret_forgery_late_leak.vp",
			sessions,
			"a1",
		);
		run_model_sessions("search_stuck_subterm_source_malleable.vp", sessions, "a1");
	}
	for model in [
		"search_combined_secret_forgery_same_oracle_late_leak.vp",
		"search_stuck_subterm_source_malleable_guarded.vp",
	] {
		run_model_sessions(model, 1, "a0");
		run_model_sessions(model, 2, "a1");
	}
}

#[test]
fn test_search_unlink_nested_requirements() {
	for sessions in [1, 2] {
		for (model, code) in [
			("search_unlink_nested_requirements.vp", "u1"),
			("search_unlink_nested_requirements_public_salts.vp", "u1"),
			("search_unlink_nested_requirements_message_query.vp", "c1u1"),
			("search_unlink_nested_requirements_guarded.vp", "u0"),
		] {
			run_model_sessions(model, sessions, code);
		}
	}
}

#[test]
fn a_link_is_narrated_with_the_disclosures_and_checks_it_rests_on() {
	for sessions in [1, 2] {
		for model in [
			"search_unlink_nested_requirements.vp",
			"search_unlink_nested_requirements_message_query.vp",
		] {
			let (results, _) =
				crate::verify::verify_with_sessions(&format!("examples/test/{model}"), sessions)
					.expect("verify");
			let linked = results.last().expect("the unlinkability query");
			let trace = &linked.summary;
			let line = |text: &str| {
				trace
					.lines()
					.position(|l| l.contains(text))
					.unwrap_or_else(|| {
						panic!(
							"{model} at {sessions}: the trace must say `{text}`. Narrated: {trace}"
						)
					})
			};
			for (salt, hash, signature, key) in [
				("ra", "hone", "sigone", "pkone"),
				("rb", "htwo", "sigtwo", "pktwo"),
			] {
				let handed = line(&format!("Attacker is handed {salt} by a leaks declaration"));
				let rebuilt = line(&format!("Attacker rebuilds {hash} from {signature} and "));
				let message = line("Attacker is handed rm by a leaks declaration in Mary.");
				let checked = line(&format!(
					"Attacker runs SIGNVERIF({key}, m, {signature}), which succeeds."
				));
				assert!(
					handed < rebuilt && rebuilt < checked && message < checked,
					"{model} at {sessions}: a salt is disclosed before its hash is rebuilt, \
					 and the message before a signature is checked. Narrated: {trace}"
				);
			}
			for text in [
				"Attacker is handed rm by a leaks declaration in Mary.",
				"Attacker rebuilds htwo from sigtwo and salttwo",
				"Attacker runs SIGNVERIF(pktwo, m, sigtwo), which succeeds.",
			] {
				assert!(
					linked.steps.iter().any(|step| step.text.contains(text)),
					"{model} at {sessions}: the structured steps carry the same evidence"
				);
			}
			assert!(
				linked
					.conclusion
					.contains("through sigone and sigtwo, linked via m, which SIGNVERIF confirms"),
				"{}",
				&*linked.conclusion
			);
		}
	}
}

#[test]
fn test_precondition_later_phase_action() {
	for sessions in [1, 2] {
		for (model, code) in [
			("precondition_later_phase_action.vp", "c1"),
			("precondition_later_phase_action_guarded.vp", "c0"),
			("precondition_later_phase_action_unconditional.vp", "c1"),
		] {
			run_model_sessions(model, sessions, code);
		}
	}
}

#[test]
fn a_trace_shows_the_later_phase_actions_its_verdict_needs() {
	let traced = |model: &str, sessions: u8| {
		let (results, _) =
			crate::verify::verify_with_sessions(&format!("examples/test/{model}"), sessions)
				.expect("verify");
		results.into_iter().next().expect("one query")
	};
	for sessions in [1, 2] {
		let needed = traced("precondition_later_phase_action.vp", sessions);
		let trace = &needed.summary;
		let line = |text: &str| trace.lines().position(|l| l.contains(text));
		let (Some(disclosed), Some(built), Some(replaced), Some(passed)) = (
			line("Attacker opens e with nil, obtaining m."),
			line("Attacker constructs SIGN(nil, m)."),
			line("Attacker replaces sig (sent by Bob to Alice) with SIGN(nil, m)."),
			line("Alice's SIGNVERIF(PUBKEY(nil), m, SIGN(nil, m))? passes"),
		) else {
			panic!(
				"Alice sends receipt only after a signature check that Bob's signature fails \
				 under the replaced key, so the trace must replace sig too. Narrated: {trace}"
			);
		};
		assert!(disclosed < built && built < replaced && replaced < passed);
		assert!(
			needed
				.steps
				.iter()
				.any(|step| step.kind == crate::verify::StepKind::Mutations
					&& step.values.iter().any(|value| value.name == "sig")),
			"the structured steps carry the phase 1 replacement"
		);
		assert_eq!(needed.options.len(), 1);
		let unneeded = traced("precondition_later_phase_action_unconditional.vp", sessions);
		assert!(
			!unneeded.summary.contains("sig") && unneeded.steps.len() == 4,
			"without the precondition nothing in phase 1 is part of the attack. Narrated: {}",
			unneeded.summary
		);
	}
}

#[test]
fn a_shared_plaintext_under_a_reused_nonce_is_walked_by_node() {
	for sessions in [1, 2] {
		run_model_sessions("aead_nonce_reuse_shared_dag.vp", sessions, "c0c0");
		run_model_sessions("aead_nonce_reuse_shared_dag_known.vp", sessions, "c1");
		run_model_sessions(
			"aead_nonce_reuse_shared_dag_known_fresh_nonce.vp",
			sessions,
			"c0",
		);
	}
}

#[test]
fn observability_walks_a_shared_tuple_by_node() {
	for sessions in [1, 2] {
		run_model_sessions("unlink_observable_shared_dag.vp", sessions, "u0");
		run_model_sessions("unlink_observable_shared_dag_roots.vp", sessions, "u0");
		run_model_sessions("unlink_observable_shared_dag_shared.vp", sessions, "u1");
	}
}

#[test]
fn replay_provenance_is_decided_once_per_run_and_value() {
	for sessions in [1, 2] {
		run_model_sessions("freshness_converging_dependencies.vp", sessions, "f0");
	}
	run_model_sessions("freshness_converging_dependencies_replayed.vp", 1, "f0");
	run_model_sessions("freshness_converging_dependencies_replayed.vp", 2, "f1");
}

#[test]
fn unequal_values_with_colliding_index_hashes_are_compared_by_node() {
	for sessions in [1, 2] {
		run_model_sessions("equivalence_colliding_hashes.vp", sessions, "c0");
	}
}

#[test]
fn test_auto_queries_under_scenario_bindings() {
	for sessions in [1, 2] {
		run_model_sessions("auto_queries_identity_scenario.vp", sessions, "c1");
		run_model_sessions("auto_queries_shared_rebound.vp", sessions, "c1");
	}
}
