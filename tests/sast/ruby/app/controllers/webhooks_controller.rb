class WebhooksController < ApplicationController
  # ruleid: rails-csrf-disabled
  skip_before_action :verify_authenticity_token, only: :create
  # ok: rails-csrf-disabled
  skip_before_action :authenticate_user!

  def create
    head :ok
  end
end

class LegacyController < ApplicationController
  # ruleid: rails-csrf-disabled
  skip_forgery_protection

  # ok: rails-csrf-disabled
  protect_from_forgery with: :exception
end
