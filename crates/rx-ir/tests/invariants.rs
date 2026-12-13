use std::sync::Arc;

use proptest::prelude::*;
use rx_ir::{
    ArgIntegrity, AssistantPart, AssistantStep, Blake3Hash, CallId, CompactionBlock,
    CompletionState, ContentPart, Conversation, EndpointFingerprint, HistoryError, ModelId,
    NetworkPolicy, NonEmptyVec, PrefixChain, PrefixSegment, ProviderAuthorityKey, ProviderId,
    ProviderReplay, PushOutcome, RawToolArgs, Seq, ToolCall, ToolName, ToolResult, ToolStatus,
    WireTurn,
};

#[test]
fn non_empty_vec_rejects_empty_json() {
    let parsed: Result<NonEmptyVec<u32>, _> = serde_json::from_str("[]");
    assert!(parsed.is_err());

    let ok = serde_json::from_str::<NonEmptyVec<u32>>("[1, 2, 3]");
    assert!(matches!(ok, Ok(v) if v.as_slice() == [1, 2, 3]));
}

#[test]
fn raw_tool_args_enforces_size_limit_on_construction_and_deserialization() {
    let ok = RawToolArgs::try_new("{}");
    assert!(ok.is_ok());

    let oversized = "a".repeat(RawToolArgs::MAX_BYTES + 1);
    assert_eq!(
        RawToolArgs::try_new(oversized.as_str()),
        Err(HistoryError::ToolArgsTooLarge {
            len: RawToolArgs::MAX_BYTES + 1
        })
    );

    let json_oversized = format!("\"{oversized}\"");
    let deser: Result<RawToolArgs, _> = serde_json::from_str(&json_oversized);
    assert!(deser.is_err());

    // Escaped oversized payload rejected directly by zero-alloc pre-scanner (`ToolArgsTooLarge`).
    let escaped_over = format!("\"\\n{}\"", "b".repeat(RawToolArgs::MAX_BYTES));
    assert!(matches!(
        RawToolArgs::from_json_str(&escaped_over),
        Err(HistoryError::ToolArgsTooLarge { .. })
    ));

    // Valid escaped payload succeeds via `from_json_str`.
    let escaped_ok = RawToolArgs::from_json_str(r#""{\"k\":\"v\n\u0041\uD83D\uDE00\"}""#);
    assert!(escaped_ok.is_ok());

    // Unpaired UTF-16 surrogate rejected cleanly as InvalidJson.
    assert!(matches!(
        RawToolArgs::from_json_str(r#""\uD800""#),
        Err(HistoryError::InvalidJson { .. })
    ));

    // Non-string JSON containers (object/array) must return InvalidJson, never ProviderReplayNestingTooDeep.
    assert!(matches!(
        RawToolArgs::from_json_str("{}"),
        Err(HistoryError::InvalidJson { .. })
    ));
    assert!(matches!(
        RawToolArgs::from_json_slice(b"[]"),
        Err(HistoryError::InvalidJson { .. })
    ));
    assert!(matches!(
        RawToolArgs::from_json_str(r#"  {"a":1}"#),
        Err(HistoryError::InvalidJson { .. })
    ));
}

#[test]
fn provider_replay_binds_authority_and_enforces_size_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let authority = ProviderAuthorityKey {
        provider: ProviderId::new("anthropic"),
        model: ModelId::new("claude-sonnet"),
        endpoint: EndpointFingerprint(Blake3Hash::hash_bytes(b"https://api.anthropic.com")),
    };
    let parts: Arc<[serde_json::Value]> = Arc::from([serde_json::json!({"type": "thinking"})]);
    let replay = ProviderReplay::try_new(authority.clone(), parts)?;

    let encoded = serde_json::to_string(&replay)?;
    let decoded: ProviderReplay = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, replay);

    // Tampering opaque_parts is rejected.
    let mut tampered_parts: serde_json::Value = serde_json::from_str(&encoded)?;
    tampered_parts["opaque_parts"] = serde_json::json!([{"type": "tampered"}]);
    assert!(serde_json::from_value::<ProviderReplay>(tampered_parts).is_err());

    // Tampering authority.provider is rejected (authority MUST be bound into BLAKE3 hash).
    let mut tampered_provider: serde_json::Value = serde_json::from_str(&encoded)?;
    tampered_provider["authority"]["provider"] = serde_json::json!("openai");
    assert!(serde_json::from_value::<ProviderReplay>(tampered_provider).is_err());

    // Tampering authority.model is rejected.
    let mut tampered_model: serde_json::Value = serde_json::from_str(&encoded)?;
    tampered_model["authority"]["model"] = serde_json::json!("gpt-5");
    assert!(serde_json::from_value::<ProviderReplay>(tampered_model).is_err());

    // Tampering authority.endpoint is rejected.
    let mut tampered_endpoint: serde_json::Value = serde_json::from_str(&encoded)?;
    tampered_endpoint["authority"]["endpoint"] =
        serde_json::to_value(EndpointFingerprint(Blake3Hash::hash_bytes(b"https://evil")))?;
    assert!(serde_json::from_value::<ProviderReplay>(tampered_endpoint).is_err());

    // Oversized replay rejected both by try_new and bounded deserializer.
    let huge = "x".repeat(ProviderReplay::MAX_BYTES + 64);
    let huge_parts: Arc<[serde_json::Value]> = Arc::from([serde_json::Value::String(huge.clone())]);
    assert!(matches!(
        ProviderReplay::try_new(authority.clone(), huge_parts),
        Err(HistoryError::ProviderReplayTooLarge { .. })
    ));
    let huge_json_str = format!(
        r#"{{"authority":{},"opaque_parts":["{}"],"hash":{}}}"#,
        serde_json::to_string(&authority)?,
        huge,
        serde_json::to_string(&Blake3Hash([0; 32]))?
    );
    assert!(serde_json::from_str::<ProviderReplay>(&huge_json_str).is_err());

    // Oversized authority.provider / authority.model MUST count toward MAX_BYTES.
    let huge_authority = ProviderAuthorityKey {
        provider: ProviderId::new("p".repeat(ProviderReplay::MAX_BYTES)),
        model: ModelId::new("m"),
        endpoint: EndpointFingerprint(Blake3Hash::hash_bytes(b"ep")),
    };
    let tiny_parts: Arc<[serde_json::Value]> = Arc::from([]);
    assert!(matches!(
        ProviderReplay::try_new(huge_authority.clone(), tiny_parts),
        Err(HistoryError::ProviderReplayTooLarge { .. })
    ));
    let huge_auth_json = format!(
        r#"{{"authority":{},"opaque_parts":[],"hash":{}}}"#,
        serde_json::to_string(&huge_authority)?,
        serde_json::to_string(&Blake3Hash([0; 32]))?
    );
    assert!(serde_json::from_str::<ProviderReplay>(&huge_auth_json).is_err());

    // Exact MAX_BYTES boundary succeeds in both try_new and Deserialize; MAX_BYTES + 1 fails.
    // authority budget = provider(1) + model(1) + endpoint(32) = 34 bytes;
    // opaque_parts `["a...a"]` = 4 framing bytes + payload.len().
    let small_auth = ProviderAuthorityKey {
        provider: ProviderId::new("p"),
        model: ModelId::new("m"),
        endpoint: EndpointFingerprint(Blake3Hash::hash_bytes(b"ep")),
    };
    let exact_str_len = ProviderReplay::MAX_BYTES - 34 - 4;
    let exact_parts: Arc<[serde_json::Value]> =
        Arc::from([serde_json::Value::String("a".repeat(exact_str_len))]);
    let exact_replay = ProviderReplay::try_new(small_auth.clone(), exact_parts)?;
    let exact_json = serde_json::to_string(&exact_replay)?;
    let exact_decoded: ProviderReplay = ProviderReplay::from_json_str(&exact_json)?;
    assert_eq!(exact_decoded.hash(), exact_replay.hash());

    // Escaped oversized strings (both 2 MiB < MAX_WIRE_BYTES and 8 MiB > MAX_WIRE_BYTES)
    // MUST be rejected directly by the zero-alloc pre-scanner (`ProviderReplayTooLarge`),
    // never reaching `serde_json`'s internal scratch buffer!
    let escaped_2mib = format!(
        r#"{{"authority":{},"opaque_parts":["\n{}"],"hash":{}}}"#,
        serde_json::to_string(&small_auth)?,
        "z".repeat(2 * 1024 * 1024),
        serde_json::to_string(&Blake3Hash([0; 32]))?
    );
    assert!(matches!(
        ProviderReplay::from_json_str(&escaped_2mib),
        Err(HistoryError::ProviderReplayTooLarge { .. })
    ));
    let escaped_8mib = format!(
        r#"{{"authority":{},"opaque_parts":["\n{}"],"hash":{}}}"#,
        serde_json::to_string(&small_auth)?,
        "z".repeat(8 * 1024 * 1024),
        serde_json::to_string(&Blake3Hash([0; 32]))?
    );
    assert!(matches!(
        ProviderReplay::from_json_str(&escaped_8mib),
        Err(HistoryError::ProviderReplayTooLarge { .. })
    ));

    // Canonical hash is independent of object key insertion order (immune to `preserve_order`).
    let mut map_ab = serde_json::Map::new();
    map_ab.insert(String::from("a"), serde_json::json!({"x": 1, "y": 2}));
    map_ab.insert(String::from("b"), serde_json::json!(true));
    let mut map_ba = serde_json::Map::new();
    map_ba.insert(String::from("b"), serde_json::json!(true));
    map_ba.insert(String::from("a"), serde_json::json!({"y": 2, "x": 1}));
    let r_ab = ProviderReplay::try_new(
        small_auth.clone(),
        Arc::from([serde_json::Value::Object(map_ab)]),
    )?;
    let r_ba = ProviderReplay::try_new(
        small_auth.clone(),
        Arc::from([serde_json::Value::Object(map_ba)]),
    )?;
    assert_eq!(r_ab.hash(), r_ba.hash());

    let over_by_one_parts: Arc<[serde_json::Value]> =
        Arc::from([serde_json::Value::String("a".repeat(exact_str_len + 1))]);
    assert!(matches!(
        ProviderReplay::try_new(small_auth.clone(), over_by_one_parts),
        Err(HistoryError::ProviderReplayTooLarge { .. })
    ));

    // Exact MAX_NESTING_DEPTH - 1 boundary MUST round-trip cleanly standalone AND embedded
    // inside WireTurn::Assistant / WireTurn::Compaction under serde_json's default depth limit.
    let mut max_ok_nested = serde_json::Value::Null;
    for _ in 0..(ProviderReplay::MAX_NESTING_DEPTH - 1) {
        max_ok_nested = serde_json::Value::Array(vec![max_ok_nested]);
    }
    let max_ok_replay = ProviderReplay::try_new(small_auth.clone(), Arc::from([max_ok_nested]))?;
    let max_ok_json = serde_json::to_string(&max_ok_replay)?;
    assert_eq!(ProviderReplay::from_json_str(&max_ok_json)?, max_ok_replay);
    assert_eq!(
        serde_json::from_str::<ProviderReplay>(&max_ok_json)?,
        max_ok_replay
    );
    let embedded_assistant = WireTurn::Assistant(AssistantStep {
        parts: vec![],
        replay: Some(max_ok_replay.clone()),
        usage: None,
        completion: CompletionState::Complete,
    });
    let embedded_assistant_json = serde_json::to_string(&embedded_assistant)?;
    assert_eq!(
        serde_json::from_str::<WireTurn>(&embedded_assistant_json)?,
        embedded_assistant
    );
    let embedded_compaction = WireTurn::Compaction(CompactionBlock {
        summary_markdown: String::from("s"),
        replay_fallback: String::from("f"),
        native_payload: Some(max_ok_replay),
        compacted_through_seq: Seq(1),
    });
    let embedded_compaction_json = serde_json::to_string(&embedded_compaction)?;
    assert_eq!(
        serde_json::from_str::<WireTurn>(&embedded_compaction_json)?,
        embedded_compaction
    );

    // Exact MAX_NESTING_DEPTH (one over allowed inner depth) is rejected identically by both
    // try_new and from_json_str without stack overflow.
    let mut nested = serde_json::Value::Null;
    for _ in 0..ProviderReplay::MAX_NESTING_DEPTH {
        nested = serde_json::Value::Array(vec![nested]);
    }
    let deep_parts: Arc<[serde_json::Value]> = Arc::from([nested]);
    assert_eq!(
        ProviderReplay::try_new(small_auth.clone(), deep_parts),
        Err(HistoryError::ProviderReplayNestingTooDeep {
            max_depth: ProviderReplay::MAX_NESTING_DEPTH,
        })
    );
    let open = "[".repeat(ProviderReplay::MAX_NESTING_DEPTH);
    let close = "]".repeat(ProviderReplay::MAX_NESTING_DEPTH);
    let deep_json = format!(
        r#"{{"authority":{},"opaque_parts":[{open}{close}],"hash":{}}}"#,
        serde_json::to_string(&small_auth)?,
        serde_json::to_string(&Blake3Hash([0; 32]))?
    );
    assert_eq!(
        ProviderReplay::from_json_str(&deep_json),
        Err(HistoryError::ProviderReplayNestingTooDeep {
            max_depth: ProviderReplay::MAX_NESTING_DEPTH,
        })
    );
    Ok(())
}

fn arb_json_value() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        any::<u64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        prop_oneof![
            Just(0.0_f64),
            Just(-0.0_f64),
            Just(1.5_f64),
            Just(-42.75_f64),
            Just(1e20_f64),
        ]
        .prop_filter_map("finite float", |f| {
            serde_json::Number::from_f64(f).map(serde_json::Value::Number)
        }),
        // Include control characters, quotes, backslashes, and multibyte UTF-8.
        "[\\x00-\\x22\\\\a-zA-Z0-9\u{00e9}\u{4e2d}]{0,16}".prop_map(serde_json::Value::String),
    ];
    leaf.prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(serde_json::Value::Array),
            prop::collection::btree_map("[a-z\"\\\\\\x00-\\x1f]{0,6}", inner, 0..4).prop_map(|m| {
                let mut map = serde_json::Map::new();
                for (k, v) in m {
                    map.insert(k, v);
                }
                serde_json::Value::Object(map)
            }),
        ]
    })
}

proptest! {
    #[test]
    fn provider_replay_streaming_hash_matches_serde_json_compact_encoding(
        parts in prop::collection::vec(arb_json_value(), 0..4),
    ) {
        let authority = ProviderAuthorityKey {
            provider: ProviderId::new("anthropic"),
            model: ModelId::new("claude-sonnet"),
            endpoint: EndpointFingerprint(Blake3Hash::hash_bytes(b"https://api.anthropic.com")),
        };
        let parts_arc: Arc<[serde_json::Value]> = Arc::from(parts);
        let replay = ProviderReplay::try_new(authority.clone(), parts_arc.clone())
            .map_err(|e| TestCaseError::fail(format!("try_new failed: {e}")))?;

        // Independently compute expected BLAKE3 hash using `serde_json::to_vec`.
        let encoded_parts = serde_json::to_vec(&*parts_arc)
            .map_err(|e| TestCaseError::fail(format!("to_vec failed: {e}")))?;
        let mut expected_hasher = blake3::Hasher::new();
        expected_hasher.update(b"rx.provider_replay.v1");
        expected_hasher.update(&(authority.provider.as_str().len() as u64).to_le_bytes());
        expected_hasher.update(authority.provider.as_str().as_bytes());
        expected_hasher.update(&(authority.model.as_str().len() as u64).to_le_bytes());
        expected_hasher.update(authority.model.as_str().as_bytes());
        expected_hasher.update(authority.endpoint.0.as_bytes());
        expected_hasher.update(&(encoded_parts.len() as u64).to_le_bytes());
        expected_hasher.update(&encoded_parts);
        let expected_hash = Blake3Hash(*expected_hasher.finalize().as_bytes());

        prop_assert_eq!(replay.hash(), expected_hash);

        let serialized = serde_json::to_string(&replay)
            .map_err(|e| TestCaseError::fail(format!("to_string failed: {e}")))?;
        let roundtrip: ProviderReplay = serde_json::from_str(&serialized)
            .map_err(|e| TestCaseError::fail(format!("from_str failed: {e}")))?;
        prop_assert_eq!(roundtrip, replay);
    }
}

#[test]
fn prefix_segment_uses_length_prefixed_framing_without_nul_collision() {
    let seg_a = PrefixSegment::new("a\0b", "c", true);
    let seg_b = PrefixSegment::new("a", "b\0c", true);
    assert_ne!(seg_a.hash(), seg_b.hash());
    assert_eq!(seg_a.id(), "a\0b");
    assert_eq!(seg_a.text(), "c");
    assert!(seg_a.cacheable());
}

#[test]
fn conversation_enforces_strict_tool_pairing_preserves_self_on_error_and_supports_compaction()
-> Result<(), Box<dyn std::error::Error>> {
    let args = RawToolArgs::try_new("{}")?;

    // Stream-truncated call rejected while preserving Conversation ownership.
    let conv = Conversation::new().push_user(vec![ContentPart::Text(String::from("hi"))]);
    let truncated = AssistantStep {
        parts: vec![AssistantPart::LocalToolCall(ToolCall {
            id: CallId::new("c1"),
            provider_call_id: None,
            name: ToolName::new("read_file"),
            args: args.clone(),
            integrity: ArgIntegrity::StreamTruncated,
        })],
        replay: None,
        usage: None,
        completion: CompletionState::TruncatedLength,
    };
    let conv = match conv.push_assistant(truncated) {
        Err((HistoryError::TruncatedToolCallCannotExecute(id), returned)) => {
            assert_eq!(id, CallId::new("c1"));
            assert_eq!(returned.turns().len(), 1);
            returned
        }
        other => return Err(format!("expected truncated error, got {other:?}").into()),
    };

    // Duplicate call ids rejected while preserving Conversation ownership.
    let duplicate = AssistantStep {
        parts: vec![
            AssistantPart::LocalToolCall(ToolCall {
                id: CallId::new("c1"),
                provider_call_id: None,
                name: ToolName::new("read_file"),
                args: args.clone(),
                integrity: ArgIntegrity::Complete,
            }),
            AssistantPart::LocalToolCall(ToolCall {
                id: CallId::new("c1"),
                provider_call_id: None,
                name: ToolName::new("read_file"),
                args: args.clone(),
                integrity: ArgIntegrity::Complete,
            }),
        ],
        replay: None,
        usage: None,
        completion: CompletionState::Complete,
    };
    let conv = match conv.push_assistant(duplicate) {
        Err((HistoryError::DuplicateToolCallId(id), returned)) => {
            assert_eq!(id, CallId::new("c1"));
            assert_eq!(returned.turns().len(), 1);
            returned
        }
        other => return Err(format!("expected duplicate id error, got {other:?}").into()),
    };

    // Valid two-call step requires exact 1:1 resolution and preserves PendingTools on mismatch.
    let step = AssistantStep {
        parts: vec![
            AssistantPart::LocalToolCall(ToolCall {
                id: CallId::new("c1"),
                provider_call_id: None,
                name: ToolName::new("read_file"),
                args: args.clone(),
                integrity: ArgIntegrity::Complete,
            }),
            AssistantPart::LocalToolCall(ToolCall {
                id: CallId::new("c2"),
                provider_call_id: None,
                name: ToolName::new("glob_files"),
                args,
                integrity: ArgIntegrity::Complete,
            }),
        ],
        replay: None,
        usage: None,
        completion: CompletionState::Complete,
    };
    let pending = match conv.push_assistant(step) {
        Ok(PushOutcome::AwaitTools(pending)) => pending,
        other => return Err(format!("expected pending tools, got {other:?}").into()),
    };

    // Missing one call fails and returns `pending` intact without needing clone.
    let pending = match pending.resolve(NonEmptyVec::singleton(ToolResult {
        call_id: CallId::new("c1"),
        status: ToolStatus::Success,
        content: vec![],
        overflow_blob: None,
        review_feedback: None,
    })) {
        Err((HistoryError::ToolPairingMismatch, returned)) => returned,
        other => return Err(format!("expected pairing mismatch, got {other:?}").into()),
    };

    // Crash synthesis resolves every expected call deterministically.
    let recovered = pending
        .clone()
        .synthesize_unfinished(ToolStatus::UnfinishedOnCrash, "crashed");
    assert!(matches!(
        recovered.turns().last(),
        Some(WireTurn::ToolResults(results)) if results.len() == 2
    ));

    // Exact pair succeeds, then compaction block can be pushed cleanly.
    let resolved = match pending.resolve(NonEmptyVec::new(
        ToolResult {
            call_id: CallId::new("c1"),
            status: ToolStatus::Success,
            content: vec![],
            overflow_blob: None,
            review_feedback: None,
        },
        [ToolResult {
            call_id: CallId::new("c2"),
            status: ToolStatus::Success,
            content: vec![],
            overflow_blob: None,
            review_feedback: None,
        }],
    )) {
        Ok(conv) => conv,
        Err((err, _)) => return Err(Box::new(err)),
    };
    assert_eq!(resolved.turns().len(), 3);

    let compacted = resolved.push_compaction(CompactionBlock {
        summary_markdown: String::from("# Summary"),
        replay_fallback: String::from("Summary fallback"),
        native_payload: None,
        compacted_through_seq: Seq(3),
    });
    assert!(matches!(
        compacted.turns().last(),
        Some(WireTurn::Compaction(_))
    ));
    Ok(())
}

proptest! {
    #[test]
    fn prefix_chain_extension_is_monotonic(
        base_texts in prop::collection::vec(".*", 0..6),
        extra_texts in prop::collection::vec(".*", 0..6),
    ) {
        let mut earlier = PrefixChain::new();
        for (i, text) in base_texts.iter().enumerate() {
            earlier.push(PrefixSegment::new(format!("base-{i}"), text.as_str(), true));
        }

        let mut extended = earlier.clone();
        for (i, text) in extra_texts.iter().enumerate() {
            extended.push(PrefixSegment::new(format!("extra-{i}"), text.as_str(), true));
        }

        prop_assert!(extended.extends(&earlier));
        if !extra_texts.is_empty() {
            prop_assert!(!earlier.extends(&extended));
        }
    }
}

#[test]
fn nested_raw_tool_args_and_provider_replay_precheck_before_unescaping_and_roundtrip_from_value()
-> Result<(), Box<dyn std::error::Error>> {
    let authority = ProviderAuthorityKey {
        provider: ProviderId::new("anthropic"),
        model: ModelId::new("claude-sonnet"),
        endpoint: EndpointFingerprint(Blake3Hash::hash_bytes(b"https://api.anthropic.com")),
    };

    // 1. Nested 8 MiB escaped RawToolArgs inside WireTurn::Assistant MUST fail via zero-alloc
    //    precheck at MAX_BYTES + 1 (4_194_305), proving serde_json did NOT unescape 8 MiB first.
    let huge_escaped_args = format!(r#""\n{}""#, "a".repeat(8 * 1024 * 1024));
    let wire_oversized_args = format!(
        r#"{{"Assistant":{{"parts":[{{"LocalToolCall":{{"id":"c1","provider_call_id":null,"name":"write_file","args":{huge_escaped_args},"integrity":"Complete"}}}}],"replay":null,"usage":null,"completion":"Complete"}}}}"#
    );
    let err = match serde_json::from_str::<WireTurn>(&wire_oversized_args) {
        Err(err) => err.to_string(),
        Ok(_) => return Err("expected nested oversized RawToolArgs to fail".into()),
    };
    assert!(
        err.contains("tool arguments exceed maximum size (4194305 bytes)"),
        "expected precheck short-circuit at MAX_BYTES + 1, got: {err}"
    );

    // 2. Nested 2 MiB escaped ProviderReplay inside WireTurn::Assistant MUST fail via zero-alloc
    //    precheck at MAX_BYTES + 1 (1_048_577).
    let auth_json = serde_json::to_string(&authority)?;
    let zero_hash_json = serde_json::to_string(&Blake3Hash([0; 32]))?;
    let wire_oversized_replay_2m = format!(
        r#"{{"Assistant":{{"parts":[],"replay":{{"authority":{auth_json},"opaque_parts":["\n{}"],"hash":{zero_hash_json}}},"usage":null,"completion":"Complete"}}}}"#,
        "z".repeat(2 * 1024 * 1024),
    );
    let err = match serde_json::from_str::<WireTurn>(&wire_oversized_replay_2m) {
        Err(err) => err.to_string(),
        Ok(_) => return Err("expected nested 2 MiB ProviderReplay to fail".into()),
    };
    assert!(
        err.contains("provider replay payload exceeds maximum size (1048577 bytes)"),
        "expected precheck short-circuit at MAX_BYTES + 1, got: {err}"
    );

    // 3. Nested 8 MiB escaped ProviderReplay inside WireTurn::Compaction MUST fail at MAX_WIRE_BYTES.
    let wire_oversized_replay_8m = format!(
        r#"{{"Compaction":{{"summary_markdown":"s","replay_fallback":"f","native_payload":{{"authority":{auth_json},"opaque_parts":["\n{}"],"hash":{zero_hash_json}}},"compacted_through_seq":1}}}}"#,
        "z".repeat(8 * 1024 * 1024),
    );
    let err = match serde_json::from_str::<WireTurn>(&wire_oversized_replay_8m) {
        Err(err) => err.to_string(),
        Ok(_) => return Err("expected nested 8 MiB Compaction replay to fail".into()),
    };
    assert!(
        err.contains("provider replay payload exceeds maximum size"),
        "expected ProviderReplayTooLarge error, got: {err}"
    );

    // 4. Nested MAX_NESTING_DEPTH ProviderReplay inside WireTurn::Assistant MUST be rejected.
    let open = "[".repeat(ProviderReplay::MAX_NESTING_DEPTH);
    let close = "]".repeat(ProviderReplay::MAX_NESTING_DEPTH);
    let wire_deep_replay = format!(
        r#"{{"Assistant":{{"parts":[],"replay":{{"authority":{auth_json},"opaque_parts":[{open}{close}],"hash":{zero_hash_json}}},"usage":null,"completion":"Complete"}}}}"#,
    );
    let err = match serde_json::from_str::<WireTurn>(&wire_deep_replay) {
        Err(err) => err.to_string(),
        Ok(_) => return Err("expected nested deep ProviderReplay to fail".into()),
    };
    assert!(
        err.contains("provider replay JSON nesting depth exceeds maximum (64)"),
        "expected ProviderReplayNestingTooDeep error, got: {err}"
    );

    // 5. Valid nested WireTurn (escaped RawToolArgs + valid ProviderReplay, plus None replay)
    //    round-trips identically through BOTH `from_str` AND `from_value`.
    let valid_replay = ProviderReplay::try_new(
        authority,
        Arc::from([serde_json::json!({"type": "thinking", "text": "line1\nline2"})]),
    )?;
    let valid_turn = WireTurn::Assistant(AssistantStep {
        parts: vec![AssistantPart::LocalToolCall(ToolCall {
            id: CallId::new("c1"),
            provider_call_id: Some(Arc::from("prov-1")),
            name: ToolName::new("read_file"),
            args: RawToolArgs::try_new("{\"path\":\"a\\nb\"}")?,
            integrity: ArgIntegrity::Complete,
        })],
        replay: Some(valid_replay),
        usage: None,
        completion: CompletionState::Complete,
    });
    let encoded_str = serde_json::to_string(&valid_turn)?;
    assert_eq!(serde_json::from_str::<WireTurn>(&encoded_str)?, valid_turn);
    let encoded_val = serde_json::to_value(&valid_turn)?;
    assert_eq!(serde_json::from_value::<WireTurn>(encoded_val)?, valid_turn);

    let none_replay_turn = WireTurn::Assistant(AssistantStep {
        parts: vec![],
        replay: None,
        usage: None,
        completion: CompletionState::Complete,
    });
    let none_str = serde_json::to_string(&none_replay_turn)?;
    assert_eq!(
        serde_json::from_str::<WireTurn>(&none_str)?,
        none_replay_turn
    );
    let none_val = serde_json::to_value(&none_replay_turn)?;
    assert_eq!(
        serde_json::from_value::<WireTurn>(none_val)?,
        none_replay_turn
    );
    Ok(())
}

#[test]
fn network_policy_allow_list_carries_destinations_and_roundtrips_json()
-> Result<(), Box<dyn std::error::Error>> {
    let policies = [
        NetworkPolicy::DenyAll,
        NetworkPolicy::LoopbackOnly,
        NetworkPolicy::AllowList(Vec::new()),
        NetworkPolicy::AllowList(vec![
            String::from("api.example.com"),
            String::from("cdn.example.com:443"),
        ]),
        NetworkPolicy::Unrestricted,
    ];

    for policy in policies {
        let encoded = serde_json::to_string(&policy)?;
        let decoded: NetworkPolicy = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, policy);
    }
    Ok(())
}
