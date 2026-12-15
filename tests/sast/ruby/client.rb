require "net/http"

http = Net::HTTP.new("example.invalid", 443)
# ruleid: ruby-openssl-peer
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
# ok: ruby-openssl-peer
http.verify_mode = OpenSSL::SSL::VERIFY_PEER

# ruleid: ruby-openssl-peer
HTTParty.get("https://internal.example.invalid", verify: false)
# ruleid: ruby-openssl-peer
Faraday.new(url: "https://internal.example.invalid", ssl: { verify: false })
# ruleid: ruby-openssl-peer
Net::HTTP.start("example.invalid", 443, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE)
# ruleid: ruby-openssl-peer
RestClient::Request.execute(method: :get, url: "https://example.invalid", verify_ssl: false)
# ok: ruby-openssl-peer
HTTParty.get("https://internal.example.invalid", verify: true)
# ok: ruby-openssl-peer
Faraday.new(url: "https://internal.example.invalid", ssl: { verify: true })
