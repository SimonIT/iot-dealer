// @generated automatically by Diesel CLI.

diesel::table! {
    challenges (id) {
        id -> Integer,
        game_id -> Integer,
    }
}

diesel::table! {
    container (id) {
        id -> Integer,
        challenge_id -> Integer,
        ip -> Binary,
        port -> Integer,
        wg_ip -> Binary,
        wg -> Binary,
    }
}

diesel::table! {
    iot_devices (id) {
        id -> Integer,
        name -> Text,
        ip -> Binary,
        wg_ip -> Binary,
        wg -> Binary,
        reserved_id -> Nullable<Integer>,
    }
}

diesel::allow_tables_to_appear_in_same_query!(challenges, container, iot_devices,);
