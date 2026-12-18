CREATE TABLE `challenges`(
	`id` INTEGER NOT NULL PRIMARY KEY,
	`game_id` INTEGER NOT NULL,
	`num_iot_devices` INTEGER NOT NULL
);

CREATE TABLE `containers`(
	`id` TEXT NOT NULL PRIMARY KEY,
	`challenge_id` INTEGER NOT NULL,
	`ip` TEXT NOT NULL,
	`port` INTEGER NOT NULL,
	`wg_ip` BINARY NOT NULL,
	`wg` BINARY NOT NULL,
	`started_at` BIGINT NOT NULL,
	`stopped_at` BIGINT,
	`team_id` INTEGER NOT NULL,
	`team_name` TEXT NOT NULL
);

CREATE TABLE `iot_devices`(
	`id` INTEGER NOT NULL PRIMARY KEY,
	`name` TEXT NOT NULL,
	`ip` BINARY NOT NULL,
	`wg_ip` BINARY,
	`wg` BINARY NOT NULL,
	`reserved_id` TEXT
);

CREATE TABLE `payloads`(
	`id` INTEGER NOT NULL PRIMARY KEY,
	`name` TEXT NOT NULL,
	`data` BINARY NOT NULL
);

CREATE TABLE `challenge_payloads`(
	`challenge_id` INTEGER NOT NULL REFERENCES `challenges`(`id`),
	`payload_id` INTEGER NOT NULL REFERENCES `payloads`(`id`),
	`count` INTEGER NOT NULL,
	PRIMARY KEY (`challenge_id`, `payload_id`)
);

CREATE TABLE `players`(
	`id` INTEGER NOT NULL PRIMARY KEY,
	`container_id` TEXT NOT NULL REFERENCES `containers`(`id`),
	`wg` BINARY NOT NULL
);
