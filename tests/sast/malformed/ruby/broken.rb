require "digest"

SENTINEL = [1, 2

def fingerprint(data)
  Digest::MD5.hexdigest(data)
end
