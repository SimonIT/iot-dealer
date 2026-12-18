use crate::reachability;
use crate::{DbPool, GZCTF_CONF};
use diesel::{ExpressionMethods, QueryDsl, RunQueryDsl, SqliteConnection};
use gzctf_server_api::apis::edit_api::{edit_get_game_challenge, edit_update_game_challenge};
use gzctf_server_api::models::ChallengeUpdateModel;
use types::models::Challenge;
use types::schema::{challenges, iot_devices};

const MARKER: &str = "<!-- iot-dealer-status -->";

/// Confirmed reachable by the last check.
fn is_confirmed_online(device_id: i32) -> bool {
    reachability::reachability(device_id).is_some_and(|r| r.reachable)
}

/// Number of unreserved IoT devices confirmed online by the reachability check.
pub fn count_online(conn: &mut SqliteConnection) -> i64 {
    let ids: Vec<i32> = iot_devices::table
        .filter(iot_devices::reserved_id.is_null())
        .select(iot_devices::id)
        .load(conn)
        .unwrap_or_default();
    ids.into_iter()
        .filter(|id| is_confirmed_online(*id))
        .count() as i64
}

fn user_content(content: &str) -> &str {
    match content.find(MARKER) {
        Some(pos) => content[..pos].trim_end(),
        None => content.trim_end(),
    }
}

fn build_status(user_part: &str, available: i64, needed: i32) -> String {
    let status = if available >= i64::from(needed) {
        format!(
            "**IoT Devices:** {available} online, {needed} needed for this challenge"
        )
    } else {
        format!(
            "⚠️ **Not enough IoT devices!** Only {available} online, \
             but {needed} needed for this challenge. \
             Starting without enough devices will not be fully functional."
        )
    };

    if user_part.is_empty() {
        format!("{MARKER}\n\n{status}")
    } else {
        format!("{user_part}\n\n{MARKER}\n\n---\n\n{status}")
    }
}

/// Updates the GZ::CTF descriptions of all registered challenges with current device availability.
pub async fn update_all(pool: &DbPool) {
    let mut conn = match pool.get() {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to get DB connection for description update: {e}");
            return;
        }
    };

    let available = count_online(&mut conn);

    let all_challenges: Vec<Challenge> = match challenges::table.load(&mut conn) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to load challenges for description update: {e}");
            return;
        }
    };

    drop(conn);

    if all_challenges.is_empty() {
        debug!("No challenges to update descriptions for");
        return;
    }

    info!(
        "Updating descriptions: {available} device(s) available, {} challenge(s)",
        all_challenges.len()
    );

    for challenge in all_challenges {
        update_one(
            challenge.game_id,
            challenge.id,
            challenge.num_iot_devices,
            available,
        )
        .await;
    }
}

async fn update_one(game_id: i32, challenge_id: i32, needed: i32, available: i64) {
    let detail = match edit_get_game_challenge(&GZCTF_CONF, game_id, challenge_id).await {
        Ok(d) => d,
        Err(e) => {
            error!("Failed to get challenge {challenge_id} from GZ::CTF: {e}");
            return;
        }
    };

    let current = detail.content.as_deref().unwrap_or("");
    let user_part = user_content(current);
    let new_content = build_status(user_part, available, needed);

    if current == new_content {
        debug!("Challenge {challenge_id} description already up to date");
        return;
    }

    debug!(
        "Updating challenge {challenge_id}: user content {:?}, {available} available, {needed} needed",
        user_part
    );

    let mut update = ChallengeUpdateModel::new();
    update.content = Some(Some(new_content));

    match edit_update_game_challenge(&GZCTF_CONF, game_id, challenge_id, update).await {
        Ok(_) => info!("Updated description of challenge {challenge_id}"),
        Err(e) => error!("Failed to update description of challenge {challenge_id}: {e}"),
    }
}
