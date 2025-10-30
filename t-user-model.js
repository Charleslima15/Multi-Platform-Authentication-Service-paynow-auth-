                                          Table "public.users"
        Column         |           Type           | Collation | Nullable |           Default            
-----------------------+--------------------------+-----------+----------+------------------------------
 id                    | uuid                     |           | not null | gen_random_uuid()
 email                 | character varying(255)   |           |          | 
 phone                 | character varying(20)    |           |          | 
 password_hash         | character varying(255)   |           | not null | 
 first_name            | character varying(100)   |           |          | 
 last_name             | character varying(100)   |           |          | 
 country_code          | character varying(2)     |           | not null | 
 is_email_verified     | boolean                  |           |          | false
 is_phone_verified     | boolean                  |           |          | false
 is_2fa_enabled        | boolean                  |           |          | false
 totp_secret           | character varying(255)   |           |          | 
 kyc_status            | character varying(20)    |           |          | 'pending'::character varying
 kyc_data              | jsonb                    |           |          | 
 account_status        | character varying(20)    |           |          | 'active'::character varying
 failed_login_attempts | integer                  |           |          | 0
 last_login_at         | timestamp with time zone |           |          | 
 password_changed_at   | timestamp with time zone |           |          | 
 created_at            | timestamp with time zone |           |          | CURRENT_TIMESTAMP
 updated_at            | timestamp with time zone |           |          | CURRENT_TIMESTAMP
Indexes:
    "users_pkey" PRIMARY KEY, btree (id)
    "idx_users_country" btree (country_code)
    "idx_users_created" btree (created_at DESC)
    "idx_users_email" btree (email) WHERE email IS NOT NULL
    "idx_users_phone" btree (phone) WHERE phone IS NOT NULL
    "idx_users_status" btree (account_status)
    "users_email_key" UNIQUE CONSTRAINT, btree (email)
    "users_phone_key" UNIQUE CONSTRAINT, btree (phone)
Referenced by:
    TABLE "refresh_tokens" CONSTRAINT "refresh_tokens_user_id_fkey" FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
Triggers:
    update_users_updated_at BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()

