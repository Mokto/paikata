require "sinatra"

configure :development do
  # ok: sinatra-show-exceptions
  enable :show_exceptions
end

# ruleid: sinatra-show-exceptions
set :show_exceptions, true

get "/files" do
  # ruleid: ruby-path-traversal
  send_file File.join(settings.public_folder, params["name"])
end

get "/go" do
  # ruleid: ruby-open-redirect
  redirect params["to"]
end

get "/home" do
  # ok: ruby-open-redirect
  redirect "/dashboard?tab=#{params["tab"]}"
end

get "/report" do
  # ruleid: ruby-command-injection
  `wc -l #{params[:log]}`
end
