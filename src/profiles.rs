//! The people who use lauger: their picture, who is around now, and when someone was
//! last active. The page shows them by name and picture (`web/profiles.js`).
//!
//! Pictures come from users, so nobody ever gets a file as it was uploaded. It is decoded
//! within strict limits, cut to a small square, and saved as a new JPEG, which leaves
//! out whatever else was in the file, such as where a photo was taken.
//!
//! Someone is around if they did something in the last minutes. A tab that only stays open
//! doesn't count, and neither do scripts. Which page they are on is only in memory.

use crate::api::{self, Reply, Server, bad, blocking, broken, failure, owner_name};
use crate::audit::Action;
use crate::auth::{BY_ITSELF, Caller};
use crate::investigations::{self, known_people};
use crate::preferences::is_time_zone;
use crate::store::Store;
use crate::time::Time;
use crate::{history, keys};
use anyhow::{Context, Result, ensure};
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Extension, Path as UrlPath, Request, State as Shared};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, ImageReader, Rgb, RgbImage};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long someone counts as around after they last did something
const AROUND: Duration = Duration::from_secs(5 * 60);
/// How often to save when someone was last active
const SAVE_EVERY: Duration = Duration::from_secs(5 * 60);
/// The width and height of a saved picture, sharp also where the page shows it largest
const SIDE: u32 = 256;
/// The largest picture that is decoded. The page sends smaller ones.
const MAX_SIDE: u32 = 2_048;
const MAX_MEMORY: u64 = 64 * 1024 * 1024;
const MAX_BODY: usize = 2 * 1024 * 1024;

/// Where the pictures are
pub const PICTURES: &str = "/api/people/pictures/";

/// For `store::STEPS`. Times are in milliseconds since 1970.
pub fn make_table(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE person
         (id TEXT PRIMARY KEY, last_active INTEGER, picture BLOB, picture_name TEXT) STRICT;
         CREATE INDEX person_picture ON person (picture_name);",
    )?;
    Ok(())
}

/// For `store::STEPS`: what people say about themselves
pub fn add_details(db: &Transaction, _: &Path) -> Result<()> {
    db.execute_batch(
        "ALTER TABLE person ADD COLUMN role TEXT;
         ALTER TABLE person ADD COLUMN contact TEXT;
         ALTER TABLE person ADD COLUMN time_zone TEXT;",
    )?;
    Ok(())
}

// Who is around

/// What someone has open
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Search(String),
    Investigation(i64),
}

struct Seen {
    active: Instant,
    /// The same as a time of day
    time: i64,
    saved: Option<Instant>,
    place: Option<Place>,
}

/// Who did something since the server started, by owner
#[derive(Default)]
pub struct Around(Mutex<HashMap<String, Seen>>);

impl Around {
    fn seen(&self) -> MutexGuard<'_, HashMap<String, Seen>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Someone did something. Returns the time if it should be saved now.
    fn mark(&self, owner: &str) -> Option<i64> {
        let mut seen = self.seen();
        let (now, time) = (Instant::now(), Time::now().millis());
        let one = seen.entry(owner.into()).or_insert(Seen { active: now, time, saved: None, place: None });
        (one.active, one.time) = (now, time);
        if one.saved.is_some_and(|saved| saved.elapsed() < SAVE_EVERY) {
            return None;
        }
        one.saved = Some(now);
        Some(time)
    }

    fn go_to(&self, owner: &str, place: Option<Place>) {
        if let Some(one) = self.seen().get_mut(owner) {
            one.place = place;
        }
    }

    /// They signed out.
    pub fn leave(&self, owner: &str) {
        self.seen().remove(owner);
    }

    /// Those who are around now, and what they have open
    fn now(&self) -> BTreeMap<String, Option<Place>> {
        let seen = self.seen();
        let around = seen.iter().filter(|(_, one)| one.active.elapsed() < AROUND);
        around.map(|(owner, one)| (owner.clone(), one.place.clone())).collect()
    }
}

fn is_script(headers: &axum::http::HeaderMap) -> bool {
    keys::sent(headers).is_some()
}

/// Notice who is doing something. What the page asks by itself doesn't count.
pub async fn notice(Shared(server): Shared<Arc<Server>>, request: Request, next: Next) -> Response {
    let by_itself = request.headers().contains_key(BY_ITSELF) || is_script(request.headers());
    if !by_itself && let Some(owner) = request.extensions().get::<Caller>().and_then(|caller| caller.owner.clone()) {
        is_active(&server, owner);
    }
    next.run(request).await
}

fn is_active(server: &Arc<Server>, owner: String) {
    let Some(time) = server.around.mark(&owner) else { return };
    let server = server.clone();
    // Nobody waits for this
    tokio::task::spawn_blocking(move || {
        let saved = server.store.write(|db| {
            db.execute(
                "INSERT INTO person (id, last_active) VALUES (?1, ?2) ON CONFLICT (id) DO UPDATE SET last_active = ?2",
                (&owner, time),
            )
        });
        if let Err(error) = saved {
            eprintln!("Could not save when someone was last active: {error}");
        }
    });
}

/// When someone last did something in lauger
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Activity {
    /// In milliseconds since 1970. None if that was before lauger kept it.
    pub last_active: Option<i64>,
    /// In the last few minutes
    pub around: bool,
}

/// Of everyone, by the owner that they are now
pub fn activity(server: &Server) -> rusqlite::Result<HashMap<String, Activity>> {
    let saved: Vec<(String, i64)> = server.store.read(|db| {
        let mut find = db.prepare_cached("SELECT id, last_active FROM person WHERE last_active IS NOT NULL")?;
        find.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?.collect()
    })?;
    let seen: Vec<(String, i64)> = server.around.seen().iter().map(|(owner, one)| (owner.clone(), one.time)).collect();
    let mut all: HashMap<String, Activity> = HashMap::new();
    for (owner, time) in saved.into_iter().chain(seen) {
        let one = all.entry(server.links.now(&owner)).or_default();
        one.last_active = one.last_active.max(Some(time));
    }
    for owner in server.around.now().into_keys() {
        all.entry(server.links.now(&owner)).or_default().around = true;
    }
    Ok(all)
}

// Pictures

/// Make a small new picture out of an uploaded file.
fn redraw(file: &[u8]) -> Result<Vec<u8>> {
    let format = image::guess_format(file).ok();
    let format = format.filter(|format| matches!(format, ImageFormat::Jpeg | ImageFormat::Png));
    let mut reader = ImageReader::with_format(Cursor::new(file), format.context("send a JPEG or PNG picture")?);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_MEMORY);
    reader.limits(limits);
    let large = reader.decode().map_err(|error| match error {
        image::ImageError::Limits(_) => {
            anyhow::anyhow!("the picture can have at most {MAX_SIDE} by {MAX_SIDE} pixels")
        }
        _ => anyhow::anyhow!("the picture can't be read"),
    })?;
    // Cut first, because making a long thin picture as wide as this would need far more memory
    let side = large.width().min(large.height());
    ensure!(side > 0, "the picture is empty");
    let square = large.crop_imm((large.width() - side) / 2, (large.height() - side) / 2, side, side);
    let small = square.resize_exact(SIDE, SIDE, FilterType::Triangle).into_rgba8();
    // A JPEG can't be transparent, so put it on white
    let on_white = RgbImage::from_fn(SIDE, SIDE, |x, y| {
        let [red, green, blue, alpha] = small.get_pixel(x, y).0.map(u32::from);
        Rgb([red, green, blue].map(|color| ((color * alpha + 255 * (255 - alpha)) / 255) as u8))
    });
    let mut jpeg = Vec::new();
    DynamicImage::ImageRgb8(on_white).write_with_encoder(JpegEncoder::new_with_quality(&mut jpeg, 85))?;
    Ok(jpeg)
}

/// A new picture gets a new name, so a browser can keep the one it has.
fn picture_name(picture: &[u8]) -> String {
    Sha256::digest(picture)[..16].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn save_picture(store: &Store, id: &str, picture: Option<&[u8]>) -> rusqlite::Result<()> {
    let name = picture.map(picture_name);
    store.write(|db| {
        db.execute(
            "INSERT INTO person (id, picture, picture_name) VALUES (?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET picture = ?2, picture_name = ?3",
            (id, picture, name),
        )
    })?;
    Ok(())
}

// Request handlers

pub fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/api/people", get(show))
        .route("/api/people/around", post(around))
        .route("/api/people/picture", post(change_picture).layer(DefaultBodyLimit::max(MAX_BODY)))
        .route("/api/people/profile", post(change_profile))
        .route("/api/people/pictures/{name}", get(picture))
        .with_state(server)
}

/// Everyone who has used lauger, under the name they have now. When someone was last active is not for
/// everyone: `people` decides who sees that.
fn everyone(server: &Server, caller: &Caller) -> Reply<Vec<Value>> {
    let around = places(server, caller)?;
    let activity = activity(server)?;
    let (known, saved) = server.store.read(|db| {
        let mut find = db.prepare_cached("SELECT id, picture_name, role, contact, time_zone FROM person")?;
        let saved: HashMap<String, Value> = find
            .query_map([], |row| {
                let text = |place| row.get::<_, Option<String>>(place);
                let own = json!({ "picture": text(1)?, "role": text(2)?, "contact": text(3)?, "time_zone": text(4)? });
                Ok((row.get(0)?, own))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok::<_, rusqlite::Error>((known_people(db, caller)?, saved))
    })?;
    // With the names that they had before, which old searches still show
    let mut people: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // Someone can be around before that is saved
    for id in known.iter().chain(saved.keys()).chain(activity.keys()) {
        let now = server.links.now(id);
        let names = people.entry(now.clone()).or_default();
        names.extend([owner_name(id), owner_name(&now)].into_iter().flatten());
    }
    let people = people.into_iter().map(|(id, names)| {
        let activity = activity.get(&id).copied().unwrap_or_default();
        let own = saved.get(&id).unwrap_or(&Value::Null);
        json!({
            "id": id, "name": owner_name(&id), "names": names, "picture": own["picture"], "role": own["role"],
            "contact": own["contact"], "time_zone": own["time_zone"], "around": activity.around, "at": around.get(&id)
        })
    });
    Ok(people.collect())
}

/// What everyone who is around has open, with its name. Everyone can see every search and
/// investigation, so this shows nothing new.
fn places(server: &Server, caller: &Caller) -> Reply<BTreeMap<String, Value>> {
    let live = server.live();
    let name = |db: &Connection, place: Option<Place>| -> Result<Value> {
        Ok(match place {
            Some(Place::Search(id)) => history::brief(db, &id)?.map(|search| {
                let search = search.record(caller, &live);
                json!({ "search": id, "name": search["name"], "first_ioc": search["first_ioc"], "ioc_count": search["ioc_count"] })
            }),
            Some(Place::Investigation(id)) => {
                let title = db.query_row("SELECT title FROM investigation WHERE id = ?1", [id], |row| row.get(0));
                title.optional()?.map(|title: String| json!({ "investigation": id, "name": title }))
            }
            None => None,
        }
        .unwrap_or(Value::Null))
    };
    let around = server.around.now();
    let named = server.store.read(|db| {
        let named = around.into_iter().map(|(owner, place)| Ok((server.links.now(&owner), name(db, place)?)));
        named.collect::<Result<_>>()
    });
    named.map_err(broken)
}

/// GET /api/people
async fn show(Shared(server): Shared<Arc<Server>>, Extension(caller): Extension<Caller>) -> Reply<Json<Value>> {
    let me = caller.owner.as_ref().map(|owner| server.links.now(owner));
    let people = blocking(move || Ok(everyone(&server, &caller))).await??;
    Ok(Json(json!({ "me": me, "people": people })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Here {
    /// Did they do something in the last minute, such as moving the pointer?
    active: bool,
    at: Option<Place>,
}

/// POST /api/people/around: what the page has open, sent now and then. Replies with everyone.
async fn around(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    headers: axum::http::HeaderMap,
    body: Result<Json<Here>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Here { active, at }) = body?;
    if let Some(owner) = caller.owner.clone().filter(|_| active && !is_script(&headers)) {
        is_active(&server, owner.clone());
        server.around.go_to(&owner, at);
    }
    show(Shared(server), Extension(caller)).await
}

/// Whose profile the caller may change
fn own_name(server: &Server, caller: &Caller) -> Reply<String> {
    let Some(owner) = caller.owner.clone() else {
        return Err(failure(StatusCode::CONFLICT, "this server runs without sign-in, so there is nobody to show"));
    };
    if server.links.is_linked(&owner) {
        return Err(failure(StatusCode::CONFLICT, "this user name was replaced: sign in with the new one"));
    }
    Ok(owner)
}

/// What people say about themselves. Everyone who uses lauger sees it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    role: Option<String>,
    /// How to reach them
    contact: Option<String>,
    /// Such as "America/Chicago", if colleagues may see what time it is there
    time_zone: Option<String>,
}

/// POST /api/people/profile: only one's own
async fn change_profile(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Profile>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Profile { role, contact, time_zone }) = body?;
    let owner = own_name(&server, &caller)?;
    let text = |name, text: Option<String>, most| -> Reply<Option<String>> {
        let text = investigations::line(name, &text.unwrap_or_default(), most)?;
        Ok(Some(text).filter(|text| !text.is_empty()))
    };
    let (role, contact) = (text("the role", role, 100)?, text("how to reach you", contact, 200)?);
    let time_zone = time_zone.filter(|zone| !zone.is_empty());
    if time_zone.as_deref().is_some_and(|zone| !is_time_zone(zone)) {
        return Err(bad("that is not a time zone"));
    }
    server.record(&caller, Action::ChangeProfile, json!({}))?;
    server.store.write(|db| {
        db.execute(
            "INSERT INTO person (id, role, contact, time_zone) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (id) DO UPDATE SET role = ?2, contact = ?3, time_zone = ?4",
            (&owner, &role, &contact, &time_zone),
        )
    })?;
    Ok(Json(json!({ "role": role, "contact": contact, "time_zone": time_zone })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPicture {
    /// The file in base64, or null to remove the one there is
    picture: Option<String>,
}

/// POST /api/people/picture: only one's own
async fn change_picture(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<NewPicture>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(NewPicture { picture }) = body?;
    let owner = own_name(&server, &caller)?;
    let picture = match picture {
        Some(text) => {
            let file = BASE64_STANDARD.decode(text).map_err(|_| bad("send the picture in base64"))?;
            Some(blocking(move || Ok(redraw(&file))).await?.map_err(bad)?)
        }
        None => None,
    };
    let change = if picture.is_some() { "saved" } else { "removed" };
    server.record(&caller, Action::ChangePicture, json!({ "picture": { change: owner } }))?;
    save_picture(&server.store, &owner, picture.as_deref())?;
    Ok(Json(json!({ "picture": picture.as_deref().map(picture_name) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Whose {
    id: String,
}

/// POST /api/admin/people/remove-picture. `admin::router` makes sure that only admins get here.
pub async fn remove_picture(
    Shared(server): Shared<Arc<Server>>,
    Extension(caller): Extension<Caller>,
    body: Result<Json<Whose>, JsonRejection>,
) -> Reply<Json<Value>> {
    let Json(Whose { id }) = body?;
    let has_one = server
        .store
        .read(|db| db.prepare_cached("SELECT 1 FROM person WHERE id = ?1 AND picture IS NOT NULL")?.exists([&id]))?;
    if !has_one {
        return Err(failure(StatusCode::NOT_FOUND, "this person has no picture"));
    }
    server.record(&caller, Action::ChangePicture, json!({ "picture": { "removed": id } }))?;
    save_picture(&server.store, &id, None)?;
    Ok(Json(json!({})))
}

/// GET /api/people/pictures/{name}
async fn picture(Shared(server): Shared<Arc<Server>>, UrlPath(name): UrlPath<String>) -> Reply<Response> {
    let picture: Option<Vec<u8>> = server.store.read(|db| {
        let mut find = db.prepare_cached("SELECT picture FROM person WHERE picture_name = ?1 LIMIT 1")?;
        find.query_row([&name], |row| row.get(0)).optional()
    })?;
    let picture = picture.ok_or_else(|| api::failure(StatusCode::NOT_FOUND, "there is no such picture"))?;
    let headers = [
        (header::CONTENT_TYPE, "image/jpeg"),
        // The name changes with the picture
        (header::CACHE_CONTROL, "private, max-age=86400, immutable"),
        // `redraw` made this file, and even so it may do nothing but be shown
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; sandbox"),
    ];
    Ok((headers, picture).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{Test, elastic_with, with_admins};
    use image::{ImageEncoder, Rgba, RgbaImage};

    fn png(width: u32, height: u32, color: [u8; 4]) -> Vec<u8> {
        let mut file = Vec::new();
        let picture = RgbaImage::from_pixel(width, height, Rgba(color));
        picture.write_to(&mut Cursor::new(&mut file), ImageFormat::Png).unwrap();
        file
    }

    #[test]
    fn pictures_are_made_anew() {
        for (width, height) in [(1, 1), (300, 200), (1, MAX_SIDE), (MAX_SIDE, 3)] {
            let small = image::load_from_memory(&redraw(&png(width, height, [200, 30, 30, 255])).unwrap()).unwrap();
            assert_eq!((small.width(), small.height()), (SIDE, SIDE));
            let [red, green, _] = small.into_rgb8().get_pixel(9, 9).0;
            assert!(red > 180 && green < 50, "{red} {green}");
        }
        let clear = image::load_from_memory(&redraw(&png(9, 9, [0, 0, 0, 0])).unwrap()).unwrap();
        assert!(clear.into_rgb8().get_pixel(9, 9).0.iter().all(|&color| color > 250), "clear parts are white");

        // Nothing else in the file is kept
        let mut photo = Vec::new();
        let mut encoder = JpegEncoder::new(&mut photo);
        encoder.set_exif_metadata(b"MM\0*GPS of my home".to_vec()).unwrap();
        encoder.write_image(&[90; 300], 10, 10, image::ExtendedColorType::Rgb8).unwrap();
        photo.extend_from_slice(b"<script>alert(1)</script>");
        let has = |file: &[u8], text: &[u8]| file.windows(text.len()).any(|part| part == text);
        assert!(has(&photo, b"GPS of my home"));
        let new = redraw(&photo).unwrap();
        assert!(!has(&new, b"GPS") && !has(&new, b"script") && new.starts_with(&[0xff, 0xd8]));
    }

    #[test]
    fn other_files_are_refused() {
        let why = |file: &[u8]| redraw(file).unwrap_err().to_string();
        for file in [&b""[..], b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>", b"GIF89a\x01\0\x01\0\0\0\0;"]
        {
            assert_eq!(why(file), "send a JPEG or PNG picture");
        }
        let whole = png(200, 200, [1, 2, 3, 255]);
        assert_eq!(why(&whole[..whole.len() / 2]), "the picture can't be read");
        assert!(why(&png(MAX_SIDE + 1, 1, [0; 4])).contains("at most 2048"));
        // A small file that says it is huge
        let mut bomb = whole;
        bomb[16..24].copy_from_slice(&[0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff]);
        assert!(redraw(&bomb).is_err());
    }

    fn of(reply: &Value, id: &str) -> Value {
        let people = reply["people"].as_array().unwrap().iter();
        people.into_iter().find(|one| one["id"] == id).cloned().unwrap_or_default()
    }

    #[tokio::test]
    async fn everyone_has_a_picture_of_their_own() {
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let test = Test::with_server("pictures", with_admins(elastic), |_| ()).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await); // eve is an admin
        assert_eq!(test.status("people").await, 401);
        let send = |file: &[u8]| json!({ "picture": BASE64_STANDARD.encode(file) });
        for wrong in [json!({ "picture": "%" }), send(b"<svg/>"), json!({ "picture": null, "id": "native1/eve" })] {
            assert!([400, 422].contains(&bob.post("people/picture", wrong.clone()).await.0), "{wrong}");
        }
        let (status, saved) = bob.post("people/picture", send(&png(40, 40, [9, 9, 200, 255]))).await;
        assert_eq!(status, 200, "{saved}");
        let name = saved["picture"].as_str().unwrap();
        assert_eq!(of(&eve.get("people").await, "native1/bob")["picture"], name);

        let path = format!("people/pictures/{name}");
        assert_eq!(test.status(&path).await, 401);
        let reply = eve.client.get(format!("{}/{path}", eve.url)).send().await.unwrap();
        let header = |name: &str| reply.headers()[name].to_str().unwrap().to_string();
        assert_eq!((header("content-type"), header("x-content-type-options")), ("image/jpeg".into(), "nosniff".into()));
        assert!(header("content-security-policy").contains("default-src 'none'"));
        assert_eq!(eve.status("people/pictures/nonsense").await, 404);

        let whose = json!({ "id": "native1/bob" });
        assert_eq!(bob.post("admin/people/remove-picture", whose.clone()).await.0, 403);
        for status in [200, 404] {
            assert_eq!(eve.post("admin/people/remove-picture", whose.clone()).await.0, status);
        }
        assert_eq!(of(&eve.get("people").await, "native1/bob")["picture"], Value::Null);
        assert_eq!(eve.status(&path).await, 404);
    }

    #[tokio::test]
    async fn people_are_around_while_they_do_something() {
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let (test, server) = Test::and_server("around", with_admins(elastic), |_| ()).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let search = bob.create().await;
        let id = search.strip_prefix("searches/").unwrap();

        // An open tab is not enough
        let ping = |active: bool, at: Value| json!({ "active": active, "at": at });
        let by_itself = async |who: &Test, body: Value| {
            let request = who.client.post(format!("{}/people/around", who.url)).header(BY_ITSELF, "1").json(&body);
            request.send().await.unwrap().json::<Value>().await.unwrap()
        };
        let reply = by_itself(&eve, ping(false, json!({ "search": id }))).await;
        assert_eq!((&reply["me"], of(&reply, "native1/eve")["around"].clone()), (&json!("native1/eve"), json!(false)));
        assert_eq!(of(&reply, "native1/bob")["around"], true, "bob made a search");

        by_itself(&eve, ping(true, json!({ "search": id }))).await;
        let seen = of(&bob.get("people").await, "native1/eve");
        assert_eq!(
            (&seen["around"], &seen["at"]["search"], &seen["at"]["ioc_count"]),
            (&json!(true), &json!(id), &json!(2))
        );
        server.around.mark("native1/zoe");
        assert_eq!(of(&bob.get("people").await, "native1/zoe")["around"], true, "not saved yet, but here");
        server.around.leave("native1/zoe");
        by_itself(&eve, ping(true, json!({ "investigation": 77 }))).await;
        assert_eq!(of(&bob.get("people").await, "native1/eve")["at"], Value::Null, "there is no such investigation");

        // After a while, only the time is left, also after a restart
        let old = Instant::now().checked_sub(AROUND).unwrap();
        server.around.seen().get_mut("native1/eve").unwrap().active = old;
        let all = activity(&server).unwrap();
        assert!(!all["native1/eve"].around && all["native1/bob"].around);
        assert!(all["native1/eve"].last_active > Some(0));
        for _ in 0..500 {
            let saved =
                server.store.read(|db| db.query_row("SELECT count(last_active) FROM person", [], |row| row.get(0)));
            if saved == Ok(2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server.around.seen().clear();
        let all = activity(&server).unwrap();
        assert!(!all["native1/bob"].around && all["native1/bob"].last_active > Some(0));

        // Signing out counts right away
        by_itself(&eve, ping(true, Value::Null)).await;
        assert_eq!(eve.post("sign-out", json!({})).await.0, 200);
        assert_eq!(of(&bob.get("people").await, "native1/eve")["around"], false);
    }

    #[tokio::test]
    async fn people_say_who_they_are() {
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let test = Test::with_server("profiles", with_admins(elastic), |_| ()).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        let picture = BASE64_STANDARD.encode(png(40, 40, [9, 9, 200, 255]));
        assert_eq!(bob.post("people/picture", json!({ "picture": picture })).await.0, 200);
        let new = json!({ "role": " Night shift ", "contact": "#soc", "time_zone": "Asia/Tokyo" });
        assert_eq!(bob.post("people/profile", new).await.0, 200);
        let seen = of(&eve.get("people").await, "native1/bob");
        assert_eq!(
            (&seen["role"], &seen["contact"], &seen["time_zone"]),
            (&json!("Night shift"), &json!("#soc"), &json!("Asia/Tokyo"))
        );
        assert!(seen["picture"].is_string(), "the picture stays");
        for wrong in [json!({ "role": "a\nb" }), json!({ "contact": "x".repeat(201) }), json!({ "time_zone": "<b>" })] {
            assert_eq!(bob.post("people/profile", wrong.clone()).await.0, 400, "{wrong}");
        }
        assert_eq!(bob.post("people/profile", json!({ "id": "native1/eve" })).await.0, 400);
        assert_eq!(bob.post("people/profile", json!({})).await.0, 200);
        assert_eq!(of(&eve.get("people").await, "native1/bob")["role"], Value::Null);
    }

    #[tokio::test]
    async fn an_old_name_leads_to_the_same_person() {
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let test = Test::with_server("old_names", with_admins(elastic), |_| ()).await;
        let (bob, eve) = (test.browser("bob").await, test.browser("eve").await);
        bob.create().await;
        let link = json!({ "old": "native1/bob", "new": "saml/robert", "reason": "moved" });
        assert_eq!(eve.post("admin/names", link).await.0, 200);
        let people = eve.get("people").await;
        assert_eq!(of(&people, "saml/robert")["names"], json!(["bob", "robert"]));
        assert_eq!(of(&people, "native1/bob"), Value::Null);
    }

    #[tokio::test]
    async fn without_sign_in_there_is_nobody() {
        let elastic = elastic_with(Arc::default(), Arc::default()).await;
        let test = Test::with_server("nobody", crate::auth::Access::local(elastic), |_| ()).await;
        assert_eq!(test.get("people").await, json!({ "me": null, "people": [] }));
        assert_eq!(test.post("people/around", json!({ "active": true, "at": null })).await.0, 200);
        assert_eq!(test.post("people/picture", json!({ "picture": null })).await.0, 409);
    }
}
