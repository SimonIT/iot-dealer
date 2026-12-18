// @generated automatically by Diesel CLI.

diesel::table! {
    challenge_payloads (challenge_id, payload_id) {
        challenge_id -> Integer,
        payload_id -> Integer,
        count -> Integer,
    }
}

diesel::table! {
    challenges (id) {
        id -> Integer,
        game_id -> Integer,
        num_iot_devices -> Integer,
    }
}

diesel::table! {
    containers (id) {
        id -> Text,
        challenge_id -> Integer,
        ip -> Text,
        port -> Integer,
        wg_ip -> Binary,
        wg -> Binary,
        started_at -> BigInt,
        stopped_at -> Nullable<BigInt>,
        team_id -> Integer,
        team_name -> Text,
    }
}

diesel::table! {
    iot_devices (id) {
        id -> Integer,
        name -> Text,
        ip -> Binary,
        wg_ip -> Nullable<Binary>,
        wg -> Binary,
        reserved_id -> Nullable<Text>,
    }
}

diesel::table! {
    payloads (id) {
        id -> Integer,
        name -> Text,
        data -> Binary,
    }
}

diesel::table! {
    players (id) {
        id -> Integer,
        container_id -> Text,
        wg -> Binary,
    }
}

diesel::joinable!(challenge_payloads -> challenges (challenge_id));
diesel::joinable!(players -> containers (container_id));
diesel::joinable!(challenge_payloads -> payloads (payload_id));

diesel::allow_tables_to_appear_in_same_query!(
    challenge_payloads,
    challenges,
    containers,
    iot_devices,
    payloads,
    players,
);
