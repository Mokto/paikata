Rails.application.configure do
  # ok: rails-production-ssl
  config.force_ssl = true
  # ok: rails-production-debug-errors
  config.consider_all_requests_local = true
end
