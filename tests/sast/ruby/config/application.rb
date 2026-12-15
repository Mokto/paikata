module Example
  class Application < Rails::Application
    # ok: rails-csrf-disabled
    config.action_controller.allow_forgery_protection = true
    # ruleid: rails-csrf-disabled
    config.action_controller.allow_forgery_protection = false
  end
end
