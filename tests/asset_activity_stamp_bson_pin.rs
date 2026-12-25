//! THE MONGO-SHAPED ACTIVITY-STAMP PIN (pdt record #18's required next-train
//! leg — kavosh's fde06024 MAJOR latent + d51b2e46; the second stamp's
//! storage face).
//!
//! THE SHAPE UNDER TEST: `MongoAssetRepository::touch_last_activity` `$set`s
//! `last_activity_at` as a NATIVE `bson::DateTime` on every relation touch —
//! and the Mongo read path is serde end-to-end (`Collection<Asset>::find_one`
//! → `Asset::deserialize`). The compact lane (SearchResult) already carries
//! `with = "opt_datetime_format"`; the FULL `Asset` field did not — so a
//! document carrying the native form had no reader on the full lane.
//!
//! THE PIN: a full `Asset` hydrates from a document whose activity stamp is
//! (1) a native bson::DateTime — the exact storage shape the repository
//! writes; (2) an RFC3339 string — the form the pre-cure serde path wrote
//! (legacy rows stay readable); (3) absent — the key is omitted, never a
//! fabricated copy of `updated_at`; (4) JSON, where the field must OMIT when
//! absent and serialize as RFC3339 when present (the wire face unchanged).
//!
//! CONTROL-F (the mutation that must bite): remove `with = "opt_datetime_format"`
//! from `Asset.last_activity_at` → exactly the native-form pin fails.

use bson::{doc, Bson, DateTime as BsonDateTime};
use chrono::Utc;
use pdt::models::Asset;

const PARENT_ID: &str = "b5a05d42-983d-48f2-ac10-1d72bc231918";
const CONTENT_MILLIS: i64 = 1_700_000_000_000;
const ACTIVITY_MILLIS: i64 = 1_700_000_000_001;

fn doc_with_activity(value: Option<Bson>) -> bson::Document {
    let mut d = doc! {
        "_id": PARENT_ID,
        "title": "parent",
        "tags": [],
        "metadata": {},
        "created_at": BsonDateTime::from_millis(CONTENT_MILLIS),
        "updated_at": BsonDateTime::from_millis(CONTENT_MILLIS),
        "created_by": "u",
        "updated_by": "u",
    };
    if let Some(v) = value {
        d.insert("last_activity_at", v);
    }
    d
}

/// (1) THE NATIVE FORM — the storage shape touch_last_activity writes. The
/// full lane must read it through the SAME helper the compact lane uses.
#[test]
fn full_asset_hydrates_a_native_bson_activity_stamp() {
    let document = doc_with_activity(Some(BsonDateTime::from_millis(ACTIVITY_MILLIS).into()));
    let asset = bson::from_document::<Asset>(document).expect(
        "a NATIVE bson::DateTime activity stamp (what touch_last_activity $sets) must hydrate the full Asset",
    );
    assert_eq!(
        asset.last_activity_at.map(|d| d.timestamp_millis()),
        Some(ACTIVITY_MILLIS),
        "the activity stamp is the stored value, never a copy of updated_at"
    );
    assert_eq!(asset.updated_at.timestamp_millis(), CONTENT_MILLIS);
    assert_ne!(
        asset.last_activity_at,
        Some(asset.updated_at),
        "the two clocks stay DISTINCT values"
    );
}

/// (2) THE LEGACY STRING FORM — rows the pre-cure path serialized as
/// RFC3339 strings must keep hydrating (a cure may not orphan old data).
#[test]
fn full_asset_hydrates_a_legacy_string_activity_stamp() {
    let document = doc_with_activity(Some(Bson::String(
        "2026-12-14T14:17:09.554891185+00:00".to_string(),
    )));
    let asset =
        bson::from_document::<Asset>(document).expect("a legacy RFC3339 string stamp must hydrate");
    assert!(asset.last_activity_at.is_some(), "the string stamp is read");
}

/// (3) ABSENT — a never-referenced asset: the key is omitted and the field
/// is None (readers COALESCE; the model never fabricates the stamp).
#[test]
fn full_asset_hydrates_with_the_activity_stamp_absent() {
    let asset =
        bson::from_document::<Asset>(doc_with_activity(None)).expect("an absent stamp hydrates");
    assert!(asset.last_activity_at.is_none(), "absent stays None");
}

/// (3b) THE SAME CLASS ON THE SAME ROW — `deleted_at`: `soft_delete` writes
/// `Utc::now()` into a `doc!` (a NATIVE bson::DateTime on Mongo). The full
/// lane must read it through the same helper — the row's datetime class is
/// cured whole (2 of 2 fields), never 1-of-2 named.
#[test]
fn full_asset_hydrates_a_native_bson_deleted_at() {
    let mut document = doc_with_activity(None);
    document.insert("deleted_at", BsonDateTime::from_millis(ACTIVITY_MILLIS));
    let asset = bson::from_document::<Asset>(document).expect(
        "a NATIVE bson::DateTime deleted_at (what soft_delete $sets) must hydrate the full Asset",
    );
    assert_eq!(
        asset.deleted_at.map(|d| d.timestamp_millis()),
        Some(ACTIVITY_MILLIS)
    );
    let json = serde_json::to_value(&asset).unwrap();
    assert_eq!(
        json.get("deleted_at").and_then(|v| v.as_str()),
        Some(
            chrono::DateTime::<Utc>::from_timestamp_millis(ACTIVITY_MILLIS)
                .unwrap()
                .to_rfc3339()
                .as_str()
        ),
        "the JSON face is RFC3339, unchanged by the storage cure"
    );
}

/// (4) THE JSON FACE — the wire is unchanged by the storage cure: absent is
/// OMITTED (never `null`), present serializes as RFC3339.
#[test]
fn full_asset_json_face_omits_absent_and_serves_rfc3339_when_present() {
    let absent = bson::from_document::<Asset>(doc_with_activity(None)).unwrap();
    let json = serde_json::to_value(&absent).unwrap();
    assert!(
        json.get("last_activity_at").is_none(),
        "absent is OMITTED on the wire, never null: {json}"
    );
    let present = bson::from_document::<Asset>(doc_with_activity(Some(
        BsonDateTime::from_millis(ACTIVITY_MILLIS).into(),
    )))
    .unwrap();
    let json = serde_json::to_value(&present).unwrap();
    assert_eq!(
        json.get("last_activity_at").and_then(|v| v.as_str()),
        Some(
            chrono::DateTime::<Utc>::from_timestamp_millis(ACTIVITY_MILLIS)
                .unwrap()
                .to_rfc3339()
                .as_str()
        ),
        "present serializes as RFC3339 exactly as the compact lane does"
    );
}
