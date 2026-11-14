//! ES256 (EC P-256) JWKS verification - generated fixtures, do not hand-edit.
//! Fixtures from make_fixtures.py: P-256 key, kid "es256-test".

#![cfg(feature = "jwt")]

use mcpn_auth::jwt::verify_jwt;

const JWKS: &str = "{\"keys\": [{\"kty\": \"EC\", \"crv\": \"P-256\", \"kid\": \"es256-test\", \"x\": \"b8uHNSqdTPgzZ8PFOrZHzH9nwS4dcpgbgMqR_xmP_sE\", \"y\": \"RRx3W1ql8u7ihIwe-Mo035QJVhvmtC6_-SqEduBb0Jk\"}]}";
const OCT_JWKS: &str = "{\"keys\": [{\"kty\": \"oct\", \"kid\": \"es256-test\", \"k\": \"MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA\"}]}";
const JWT_VALID: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImVzMjU2LXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJsaXZlLXRlc3RlciIsInNjb3BlIjoibWNwOnRvb2xzOmludm9rZSIsIm5iZiI6MTc5NDYzMTI5OCwiZXhwIjoxNzk0NjM0OTU4LCJpYXQiOjE3OTQ2MzEzNTh9.Vg-yOUgIJpA7N44AQx_Hihm6K3Tnj4ar_l3Y8OWTO30xtj3A3kB30XShu-yd4QBGTt4DY4uGA9O1TQBrLKtzIA";
const JWT_EXPIRED: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImVzMjU2LXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJsaXZlLXRlc3RlciIsInNjb3BlIjoibWNwOnRvb2xzOmludm9rZSIsIm5iZiI6MTc5NDYyNDE1OCwiZXhwIjoxNzk0NjI3NzU4LCJpYXQiOjE3OTQ2MjQxNTh9.F6Tqb_OhlP7UFblgU-jSbg7sUXbnYIdXRVuEfz7FEgZDFNJPqcsQU4LuLfF0epBnLt19r1rfZ15qiKwU-8Jdqg";
const JWT_TAMPERED: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImVzMjU2LXRlc3QiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJsaXZlLXRlc3RlciIsInNjb3BlIjoibWNwOnRvb2xzOmludm9rZSIsIm5iZiI6MTc5NDYzMTI5OCwiZXhwIjoxNzk0NjM0OTU4LCJpYXQiOjE3OTQ2MzEzNTh9.Vg-yOUgIJpA7N44AQx_Hihm6K3Tnj4ar_l3Y8OWTO30xtj3A3kB30XShu-yd4QBGTt4DY4uGA9O1TQBrLKtzAA";

#[test]
fn es256_valid_accepts() {
    let c = verify_jwt(JWT_VALID, JWKS, None, None).expect("valid ES256 must verify");
    assert_eq!(c.cid, "live-tester");
    assert!(c.scopes.iter().any(|s| s == "mcp:tools:invoke"));
}

#[test]
fn es256_expired_rejects() {
    assert!(verify_jwt(JWT_EXPIRED, JWKS, None, None).is_err());
}

#[test]
fn es256_tampered_rejects() {
    assert!(verify_jwt(JWT_TAMPERED, JWKS, None, None).is_err());
}

#[test]
fn oct_jwk_rejects_fail_closed() {
    assert!(verify_jwt(JWT_VALID, OCT_JWKS, None, None).is_err());
}
