ALTER TABLE utilisateur

    ADD COLUMN email VARCHAR(254),

    ADD COLUMN password_hash TEXT,

    ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT FALSE,

    ADD COLUMN mfa_required BOOLEAN NOT NULL DEFAULT TRUE,

    ADD COLUMN encrypted_totp_secret BYTEA,

    ADD COLUMN last_totp_counter BIGINT;


ALTER TABLE utilisateur

    ADD CONSTRAINT uq_utilisateur_email
        UNIQUE (email),

    ADD CONSTRAINT ck_utilisateur_email
        CHECK (
            email IS NULL
            OR (
                email = lower(btrim(email))
                AND length(email) > 0
            )
        ),

    ADD CONSTRAINT ck_utilisateur_enabled_credentials
        CHECK (
            NOT enabled
            OR (
                email IS NOT NULL
                AND password_hash IS NOT NULL
                AND length(password_hash) > 0
            )
        ),

    ADD CONSTRAINT ck_utilisateur_totp_counter
        CHECK (
            last_totp_counter IS NULL
            OR last_totp_counter >= 0
        ),

    ADD CONSTRAINT ck_utilisateur_totp_secret
        CHECK (
            encrypted_totp_secret IS NULL
            OR octet_length(encrypted_totp_secret) > 0
        ),

    ADD CONSTRAINT ck_utilisateur_totp_counter_secret
        CHECK (
            last_totp_counter IS NULL
            OR encrypted_totp_secret IS NOT NULL
        ),

    ADD CONSTRAINT ck_utilisateur_enabled_mfa
        CHECK (
            NOT enabled
            OR NOT mfa_required
            OR encrypted_totp_secret IS NOT NULL
        );


CREATE TABLE utilisateur_role (

    utilisateur_id UUID NOT NULL,

    role VARCHAR(64) NOT NULL,

    CONSTRAINT pk_utilisateur_role
        PRIMARY KEY (utilisateur_id, role),

    CONSTRAINT fk_utilisateur_role_utilisateur
        FOREIGN KEY (utilisateur_id)
        REFERENCES utilisateur (id)
        ON DELETE CASCADE,

    CONSTRAINT ck_utilisateur_role
        CHECK (
            role = btrim(role)
            AND length(role) > 0
        )
);
