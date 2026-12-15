Rails.application.configure do
  # ok: rails-csrf-disabled
  config.action_controller.allow_forgery_protection = false
  # ok: ruby-hardcoded-secret
  config.secret_key_base = "test-only-secret-key-base"
end
