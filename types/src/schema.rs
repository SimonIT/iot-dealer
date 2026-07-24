// @generated automatically by Diesel CLI.

diesel::table! {
    challenges (id) {
        id -> Integer,
        game_id -> Integer,
        num_iot_devices -> Integer,
    }
}

diesel::table! {
    container (id) {
        id -> Text,
        challenge_id -> Integer,
        ip -> Text,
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
        reserved_id -> Nullable<Text>,
    }
}

diesel::allow_tables_to_appear_in_same_query!(challenges, container, iot_devices,);
