class SessionsController < ApplicationController
  def create
    # ruleid: ruby-cookie-insecure
    cookies[:remember] = { value: "1", httponly: false }
    # ruleid: ruby-cookie-insecure
    cookies.signed[:user_id] = { value: 42, secure: false, httponly: true }
    # ok: ruby-cookie-insecure
    cookies.encrypted[:user_id] = { value: 42, secure: true, httponly: true }
    head :ok
  end

  def cors
    response.headers["Access-Control-Allow-Credentials"] = "true"
    # ruleid: ruby-cors-any-origin-credentials
    response.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
    head :ok
  end

  def public_cors
    # ok: ruby-cors-any-origin-credentials
    response.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
    head :ok
  end
end
