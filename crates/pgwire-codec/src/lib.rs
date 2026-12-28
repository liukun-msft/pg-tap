//! Sans-IO PostgreSQL Wire Protocol v3.0 frame parser and encoder.
//!
//! Designed for zero-allocation-overhead protocol tapping with strict length,
//! NUL-terminator, and UTF-8 safety checks so malformed wire packets never panic or OOM.

pub mod backend;
pub mod error;
pub mod frontend;
pub mod startup;
pub mod types;
mod util;

pub use backend::{decode_backend_message, encode_backend_message, BackendDecoder, BackendMessage};
pub use error::CodecError;
pub use frontend::{
    decode_frontend_message, encode_frontend_frame, encode_frontend_message, FrontendDecoder,
    FrontendFrame, FrontendMessage,
};
pub use startup::{encode_startup_frame, peek_ssl_request, StartupDecoder, StartupFrame};
pub use types::{
    format_bytes_safe, format_hex, AuthMethod, DescribeTarget, ErrorFields, FieldDescription,
    FormatCode, TransactionStatus, CANCEL_REQUEST_CODE, DEFAULT_MAX_MESSAGE_SIZE,
    GSSENC_REQUEST_CODE, PROTOCOL_VERSION_3_0, SSL_REQUEST_CODE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, Bytes, BytesMut};
    use proptest::prelude::*;

    #[test]
    fn startup_handshake_and_ssl_sequence() {
        let mut wire = BytesMut::new();
        encode_startup_frame(&StartupFrame::SslRequest, &mut wire);
        encode_startup_frame(
            &StartupFrame::StartupMessage {
                protocol_version: PROTOCOL_VERSION_3_0,
                params: vec![
                    ("user".into(), "postgres".into()),
                    ("database".into(), "appdb".into()),
                    ("application_name".into(), "orders-svc".into()),
                ],
            },
            &mut wire,
        );
        encode_frontend_message(&FrontendMessage::Query("SELECT 1".into()), &mut wire);

        let mut dec = FrontendDecoder::default();
        assert!(dec.is_in_startup());

        let f1 = dec.decode(&mut wire).unwrap().unwrap();
        assert_eq!(f1, FrontendFrame::Startup(StartupFrame::SslRequest));
        // Still in startup after SSLRequest!
        assert!(dec.is_in_startup());

        let f2 = dec.decode(&mut wire).unwrap().unwrap();
        match f2 {
            FrontendFrame::Startup(ref sf) => {
                assert_eq!(sf.user(), Some("postgres"));
                assert_eq!(sf.database(), Some("appdb"));
                assert_eq!(sf.application_name(), Some("orders-svc"));
            }
            _ => panic!("expected StartupMessage"),
        }
        assert!(!dec.is_in_startup());

        let f3 = dec.decode(&mut wire).unwrap().unwrap();
        assert_eq!(
            f3,
            FrontendFrame::Message(FrontendMessage::Query("SELECT 1".into()))
        );
        assert!(dec.decode(&mut wire).unwrap().is_none());
    }

    #[test]
    fn startup_cancel_and_gss_requests() {
        let mut wire = BytesMut::new();
        encode_startup_frame(
            &StartupFrame::CancelRequest {
                pid: 4242,
                secret_key: 998877,
            },
            &mut wire,
        );
        encode_startup_frame(&StartupFrame::GssEncRequest, &mut wire);

        let dec = StartupDecoder::default();
        assert_eq!(
            dec.decode(&mut wire).unwrap(),
            Some(StartupFrame::CancelRequest {
                pid: 4242,
                secret_key: 998877,
            })
        );
        assert_eq!(
            dec.decode(&mut wire).unwrap(),
            Some(StartupFrame::GssEncRequest)
        );
    }

    #[test]
    fn extended_query_frontend_roundtrip() {
        let msgs = vec![
            FrontendMessage::Parse {
                name: "s1".into(),
                query: "SELECT * FROM users WHERE id = $1 AND tag = $2".into(),
                param_types: vec![23, 25],
            },
            FrontendMessage::Bind {
                portal: "p1".into(),
                statement: "s1".into(),
                param_formats: vec![FormatCode::Text, FormatCode::Binary],
                params: vec![Some(Bytes::from_static(b"42")), None],
                result_formats: vec![FormatCode::Text],
            },
            FrontendMessage::Describe {
                target: DescribeTarget::Portal,
                name: "p1".into(),
            },
            FrontendMessage::Execute {
                portal: "p1".into(),
                max_rows: 100,
            },
            FrontendMessage::Close {
                target: DescribeTarget::Statement,
                name: "s1".into(),
            },
            FrontendMessage::Flush,
            FrontendMessage::Sync,
            FrontendMessage::Terminate,
        ];

        let mut wire = BytesMut::new();
        for m in &msgs {
            encode_frontend_message(m, &mut wire);
        }

        // Feed byte-by-byte to test arbitrary fragmentation!
        let mut dec = FrontendDecoder::post_startup(DEFAULT_MAX_MESSAGE_SIZE);
        let mut rx = BytesMut::new();
        let mut decoded = Vec::new();
        for b in wire {
            rx.put_u8(b);
            while let Some(FrontendFrame::Message(m)) = dec.decode(&mut rx).unwrap() {
                decoded.push(m);
            }
        }
        assert_eq!(decoded, msgs);
    }

    #[test]
    fn backend_messages_roundtrip_fragmented() {
        let msgs = vec![
            BackendMessage::SslNegotiation(b'N'),
            BackendMessage::Authentication(AuthMethod::Ok),
            BackendMessage::ParameterStatus {
                name: "server_version".into(),
                value: "16.4".into(),
            },
            BackendMessage::BackendKeyData {
                pid: 1234,
                secret_key: 5678,
            },
            BackendMessage::ReadyForQuery(TransactionStatus::Idle),
            BackendMessage::ParseComplete,
            BackendMessage::BindComplete,
            BackendMessage::RowDescription(vec![FieldDescription {
                name: "id".into(),
                table_oid: 16384,
                column_attr: 1,
                type_oid: 23,
                type_size: 4,
                type_modifier: -1,
                format_code: FormatCode::Text,
            }]),
            BackendMessage::DataRow {
                columns: vec![Some(Bytes::from_static(b"123")), None],
                wire_bytes: 5 + 2 + 4 + 3 + 4,
            },
            BackendMessage::CommandComplete("SELECT 1".into()),
            BackendMessage::ErrorResponse(
                ErrorFields::new("ERROR", "42P01", "relation \"missing\" does not exist")
                    .with_detail("check schema"),
            ),
            BackendMessage::CloseComplete,
            BackendMessage::NoData,
            BackendMessage::EmptyQueryResponse,
            BackendMessage::PortalSuspended,
            BackendMessage::ReadyForQuery(TransactionStatus::FailedTransaction),
        ];

        let mut wire = BytesMut::new();
        for m in &msgs {
            encode_backend_message(m, &mut wire);
        }

        let mut dec = BackendDecoder::default();
        dec.expect_ssl_response();

        let mut rx = BytesMut::new();
        let mut decoded = Vec::new();
        for chunk in wire.chunks(3) {
            rx.put_slice(chunk);
            while let Some(m) = dec.decode(&mut rx).unwrap() {
                decoded.push(m);
            }
        }
        assert_eq!(decoded, msgs);
    }

    #[test]
    fn malformed_packets_rejected_safely() {
        // Length < 4
        let mut buf = BytesMut::from(&[b'Q', 0, 0, 0, 3][..]);
        let err = decode_frontend_message(&mut buf, 1024).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength { len: 3, min: 4 }));

        // Negative length
        let mut buf = BytesMut::from(&[b'Q', 0xff, 0xff, 0xff, 0xff][..]);
        let err = decode_frontend_message(&mut buf, 1024).unwrap_err();
        assert!(matches!(err, CodecError::InvalidLength { .. }));

        // Oversized message (OOM guard)
        let mut buf = BytesMut::new();
        buf.put_u8(b'Q');
        buf.put_i32(2048);
        let err = decode_frontend_message(&mut buf, 1024).unwrap_err();
        assert!(matches!(
            err,
            CodecError::MessageTooLarge {
                len: 2048,
                max: 1024
            }
        ));

        // Missing NUL terminator in Query
        let mut buf = BytesMut::new();
        buf.put_u8(b'Q');
        buf.put_i32(8); // 4 + 4 bytes without NUL
        buf.put_slice(b"ABCD");
        let err = decode_frontend_message(&mut buf, 1024).unwrap_err();
        assert!(matches!(err, CodecError::MissingNulTerminator { .. }));

        // Non-UTF8 bytes in C-string do not panic (converted to hex)
        let mut buf = BytesMut::new();
        buf.put_u8(b'Q');
        buf.put_i32(7);
        buf.put_slice(&[0xff, 0xfe, 0x00]);
        let msg = decode_frontend_message(&mut buf, 1024).unwrap().unwrap();
        assert_eq!(msg, FrontendMessage::Query("\\xfffe".into()));

        // Invalid Bind negative param count
        let mut buf = BytesMut::new();
        buf.put_u8(b'B');
        let mut body = BytesMut::new();
        body.put_u8(0); // portal
        body.put_u8(0); // statement
        body.put_i16(-1); // invalid format count
        buf.put_i32((body.len() + 4) as i32);
        buf.put_slice(&body);
        assert!(matches!(
            decode_frontend_message(&mut buf, 1024),
            Err(CodecError::InvalidCount { .. })
        ));

        // Invalid Startup length < 8
        let mut buf = BytesMut::from(&[0, 0, 0, 4, 0, 3, 0, 0][..]);
        assert!(matches!(
            StartupDecoder::default().decode(&mut buf),
            Err(CodecError::InvalidLength { len: 4, min: 8 })
        ));
    }

    #[test]
    fn format_bytes_safe_handles_utf8_and_binary() {
        assert_eq!(format_bytes_safe(b"hello"), "hello");
        assert_eq!(format_bytes_safe(&[0xde, 0xad, 0xbe, 0xef]), "\\xdeadbeef");
        assert_eq!(format_bytes_safe(b"a\0b"), "\\x610062");
    }

    fn arb_ascii_no_nul() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9_ ,.=$'()*-]{0,40}"
    }

    proptest! {
        #[test]
        fn proptest_frontend_query_sticky_and_fragmented(
            queries in prop::collection::vec(arb_ascii_no_nul(), 1..10),
            chunk_size in 1usize..17
        ) {
            let mut wire = BytesMut::new();
            for q in &queries {
                encode_frontend_message(&FrontendMessage::Query(q.clone()), &mut wire);
            }
            let mut dec = FrontendDecoder::post_startup(DEFAULT_MAX_MESSAGE_SIZE);
            let mut rx = BytesMut::new();
            let mut out = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                rx.put_slice(chunk);
                while let Some(FrontendFrame::Message(FrontendMessage::Query(q))) = dec.decode(&mut rx).unwrap() {
                    out.push(q);
                }
            }
            prop_assert_eq!(out, queries);
            prop_assert!(rx.is_empty());
        }

        #[test]
        fn proptest_frontend_bind_roundtrip(
            portal in arb_ascii_no_nul(),
            statement in arb_ascii_no_nul(),
            params in prop::collection::vec(
                prop::option::of(prop::collection::vec(any::<u8>(), 0..32)),
                0..8
            )
        ) {
            let msg = FrontendMessage::Bind {
                portal,
                statement,
                param_formats: vec![FormatCode::Text; params.len()],
                params: params.into_iter().map(|o| o.map(Bytes::from)).collect(),
                result_formats: vec![FormatCode::Text],
            };
            let mut wire = BytesMut::new();
            encode_frontend_message(&msg, &mut wire);
            let decoded = decode_frontend_message(&mut wire, DEFAULT_MAX_MESSAGE_SIZE)
                .unwrap()
                .unwrap();
            prop_assert_eq!(decoded, msg);
        }

        #[test]
        fn proptest_arbitrary_bytes_never_panic_frontend(data in prop::collection::vec(any::<u8>(), 0..256)) {
            let mut buf = BytesMut::from(data.as_slice());
            let mut dec = FrontendDecoder::new(4096);
            for _ in 0..32 {
                match dec.decode(&mut buf) {
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
        }

        #[test]
        fn proptest_arbitrary_bytes_never_panic_backend(data in prop::collection::vec(any::<u8>(), 0..256)) {
            let mut buf = BytesMut::from(data.as_slice());
            let mut dec = BackendDecoder::new(4096);
            for _ in 0..32 {
                match dec.decode(&mut buf) {
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
}
