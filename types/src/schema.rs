// @generated automatically by Diesel CLI.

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

diesel::allow_tables_to_appear_in_same_query!(challenges, containers, iot_devices,);
