Rails.application.configure do
  # ruleid: rails-production-ssl
  config.force_ssl = false
  # ruleid: rails-production-debug-errors
  config.consider_all_requests_local = true
end
