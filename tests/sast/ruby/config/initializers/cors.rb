Rails.application.config.middleware.insert_before 0, Rack::Cors do
  allow do
    origins /.*/
    # ruleid: ruby-cors-any-origin-credentials
    resource "/api/*", headers: :any, methods: %i[get post], credentials: true
  end

  allow do
    origins "https://app.example.com"
    # ok: ruby-cors-any-origin-credentials
    resource "*", headers: :any, credentials: true
  end

  allow do
    origins "*"
    # ok: ruby-cors-any-origin-credentials
    resource "/public/*", headers: :any, methods: [:get]
  end
end
