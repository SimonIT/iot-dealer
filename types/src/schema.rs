diesel::table! {
    iot_devices (id) {
        id -> Integer,
        name -> Text,
        ip -> Blob,
        wg_ip -> Blob,
        wg -> Blob,
        reserved_id -> Nullable<Integer>,
    }
}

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
        ip -> Blob,
        port -> Integer,
        wg_ip -> Blob,
        wg -> Blob,
    }
}
