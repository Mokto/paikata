require "digest"
require "openssl"
require "jwt"
require "securerandom"

class Tokens
  SIGNING_KEY = ENV.fetch("SIGNING_KEY")

  def generate_reset_token
    # ruleid: ruby-insecure-random
    rand(36**20).to_s(36)
  end

  def assign(user)
    # ruleid: ruby-insecure-random
    user.api_key = Array.new(32) { [*"a".."z", *"0".."9"].sample }.join
    # ok: ruby-insecure-random
    user.session_token = SecureRandom.urlsafe_base64(32)
    # ok: ruby-insecure-random
    user.avatar_color = %w[red green blue].sample
    # ruleid: ruby-insecure-random
    @otp_code = Random.new.rand(100_000..999_999)
  end

  def fingerprint(data)
    # ruleid: ruby-weak-hash
    Digest::MD5.hexdigest(data)
  end

  def legacy_id(data)
    # ruleid: ruby-weak-hash
    OpenSSL::Digest.new("SHA1").hexdigest(data)
  end

  def digest(data)
    # ok: ruby-weak-hash
    Digest::SHA256.hexdigest(data)
  end

  def mac(data)
    # ok: ruby-weak-hash
    OpenSSL::HMAC.hexdigest(OpenSSL::Digest::SHA1.new, SIGNING_KEY, data)
  end

  def legacy_cipher
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher.new("des-ede3-cbc")
  end

  def ecb_cipher
    # ruleid: ruby-weak-cipher
    OpenSSL::Cipher.new("aes-256-ecb")
  end

  def modern_cipher
    # ok: ruby-weak-cipher
    OpenSSL::Cipher.new("aes-256-gcm")
  end

  def issue(payload)
    # ruleid: ruby-hardcoded-secret
    JWT.encode(payload, "s3cr3t-signing-key", "HS256")
  end

  def issue_safely(payload)
    # ok: ruby-hardcoded-secret
    JWT.encode(payload, SIGNING_KEY, "HS256")
  end

  def read(token)
    # ruleid: ruby-jwt-unverified
    JWT.decode(token, nil, false)
  end

  def read_none(token)
    # ruleid: ruby-jwt-unverified
    JWT.decode(token, SIGNING_KEY, true, algorithm: "none")
  end

  def read_safely(token)
    # ok: ruby-jwt-unverified
    JWT.decode(token, SIGNING_KEY, true, algorithm: "HS256")
  end
end
