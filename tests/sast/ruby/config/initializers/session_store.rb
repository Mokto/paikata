# ruleid: ruby-cookie-insecure
Rails.application.config.session_store :cookie_store, key: "_app_session", secure: false

# ok: ruby-cookie-insecure
Rails.application.config.session_store :cookie_store, key: "_app_session", secure: true, httponly: true

# ruleid: ruby-hardcoded-secret
Rails.application.config.secret_key_base = "8f3b1c0a9d2e4f5a6b7c8d9e0f1a2b3c"
