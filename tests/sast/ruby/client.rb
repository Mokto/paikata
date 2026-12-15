require "net/http"

http = Net::HTTP.new("example.invalid", 443)
# ruleid: ruby-openssl-peer
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
# ok: ruby-openssl-peer
http.verify_mode = OpenSSL::SSL::VERIFY_PEER
