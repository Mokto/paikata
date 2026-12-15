require "net/http"

class ProxyController < ApplicationController
  def fetch
    url = params[:url]
    # ruleid: ruby-ssrf
    body = Net::HTTP.get(URI(url))
    # ruleid: ruby-ssrf
    response = HTTParty.get(params[:endpoint], timeout: 5)
    # ruleid: ruby-ssrf
    response = Faraday.get("#{params[:host]}/status")
    # ruleid: ruby-ssrf
    image = URI.open(params[:avatar_url]).read
    # ok: ruby-ssrf
    response = HTTParty.get("https://api.example.com/users/#{params[:id]}")
    # ok: ruby-ssrf
    response = Faraday.get("https://status.example.com/" + params[:service])
    # ok: ruby-ssrf
    body = Net::HTTP.get(URI("https://example.com/feed"))
    # ruleid: ruby-ssrf
    conn = Faraday.new(url: params[:base_url])
    # ruleid: ruby-ssrf
    RestClient.post(request.headers["X-Callback"], { ok: true }.to_json)
    render plain: body
  end
end
