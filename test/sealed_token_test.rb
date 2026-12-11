require_relative "test_helper"

class SealedTokenTest < Minitest::Test
  CAP_TEST_SECRET = "sk_live_cap_test"

  def setup
    require_crypto_support!
  end

  def seal_legacy_token(payload, secret_key)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.key = Foil::Server::SealedToken.send(:derive_key, secret_key)
    nonce = cipher.random_iv
    ciphertext = cipher.update(Zlib::Deflate.deflate(JSON.generate(payload))) + cipher.final
    Base64.strict_encode64("\x01".b + nonce + ciphertext + cipher.auth_tag)
  end

  def test_verify_foil_token_with_plaintext_secret
    fixture = load_fixture("sealed-token/vector.v1.json")
    verified = Foil::Server.verify_foil_token(fixture.fetch(:token), fixture.fetch(:secretKey))

    assert_equal fixture.fetch(:payload).fetch(:session_id), verified.fetch(:session_id)
    assert_equal fixture.fetch(:payload).fetch(:decision).fetch(:event_id), verified.fetch(:decision).fetch(:event_id)
  end

  def test_verify_foil_token_with_secret_hash
    fixture = load_fixture("sealed-token/vector.v1.json")
    verified = Foil::Server.verify_foil_token(fixture.fetch(:token), fixture.fetch(:secretHash))

    assert_equal fixture.fetch(:payload).fetch(:decision).fetch(:risk_score), verified.fetch(:decision).fetch(:risk_score)
  end

  def test_verify_multi_recipient_token_with_every_active_key
    fixture = load_fixture("sealed-token/vector.v2.json")

    (fixture.fetch(:secretKeys) + fixture.fetch(:secretHashes)).each do |secret|
      verified = Foil::Server.verify_foil_token(fixture.fetch(:token), secret)
      assert_equal fixture.fetch(:payload).fetch(:session_id), verified.fetch(:session_id)
    end
  end

  def test_bot_token_attribution_uses_session_detail_shape
    fixture = load_fixture("sealed-token/vector.v2.bot.json")
    verified = Foil::Server.verify_foil_token(fixture.fetch(:token), fixture.fetch(:secretKeys).first)
    bot = verified.fetch(:attribution).fetch(:bot)

    assert_equal "bot", verified.fetch(:decision).fetch(:verdict)
    assert_equal({ kind: "actor", value: "automation", label: "Automation", confidence: 100 }, bot.fetch(:labels).first)
    entries = bot.fetch(:labels) + bot.fetch(:behaviors)
    assert_operator entries.length, :>, 1
    entries.each do |entry|
      assert_kind_of Integer, entry.fetch(:confidence)
      assert_includes 0..100, entry.fetch(:confidence)
    end
  end

  def test_bot_token_decision_carries_automation_and_anomaly_scores
    fixture = load_fixture("sealed-token/vector.v2.bot.json")
    decision = Foil::Server.verify_foil_token(fixture.fetch(:token), fixture.fetch(:secretKeys).first).fetch(:decision)

    assert_equal fixture.fetch(:payload).fetch(:decision), decision
    assert_equal({ verdict: "bot", score: 97 }, decision.fetch(:automation))
    anomaly = decision.fetch(:anomaly)
    assert_equal "elevated", anomaly.fetch(:level)
    assert_equal 72, anomaly.fetch(:score)
    assert_equal({ level: "elevated", score: 72 }, anomaly.fetch(:device))
    assert_equal({ level: "notice", score: 31 }, anomaly.fetch(:network))
    refute anomaly.fetch(:device).key?(:reasons)
  end

  def test_token_decision_without_scores_verifies
    %w[sealed-token/vector.v1.json sealed-token/vector.v2.json].each do |path|
      fixture = load_fixture(path)
      secret = fixture[:secretKey] || fixture.fetch(:secretKeys).first
      decision = Foil::Server.verify_foil_token(fixture.fetch(:token), secret).fetch(:decision)

      assert_equal fixture.fetch(:payload).fetch(:decision), decision
      assert_nil decision[:automation]
      assert_nil decision[:anomaly]
    end

    payload = load_fixture("sealed-token/vector.v1.json").fetch(:payload)
    payload = payload.merge(decision: payload.fetch(:decision).merge(automation: nil, anomaly: nil))
    decision = Foil::Server.verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET).fetch(:decision)

    assert decision.key?(:automation)
    assert_nil decision[:automation]
    assert_nil decision[:anomaly]
  end

  def test_split_only_token_decision_omits_legacy_fields
    payload = load_fixture("sealed-token/vector.v2.bot.json").fetch(:payload)
    payload = payload.merge(decision: payload.fetch(:decision).reject { |key, _| %i[verdict risk_score manipulation].include?(key) })
    decision = Foil::Server.verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET).fetch(:decision)

    assert_equal payload.fetch(:decision), decision
    %i[verdict risk_score manipulation].each do |field|
      refute decision.key?(field)
      assert_nil decision[field]
    end
    assert_equal({ verdict: "bot", score: 97 }, decision.fetch(:automation))
    assert_equal "elevated", decision.fetch(:anomaly).fetch(:level)
  end

  def test_safe_verify_foil_token_invalid_fixture
    fixture = load_fixture("sealed-token/invalid.json")
    result = Foil::Server.safe_verify_foil_token(fixture.fetch(:token), "sk_live_fixture_secret")

    refute result[:ok]
    assert_kind_of Foil::Server::TokenVerificationError, result[:error]
  end

  def test_verify_foil_token_accepts_payload_just_under_size_cap
    payload = load_fixture("sealed-token/vector.v1.json").fetch(:payload)
    payload = payload.merge(padding: "a" * (Foil::Server::SealedToken::MAX_PAYLOAD_BYTES - JSON.generate(payload).bytesize - 64))
    verified = Foil::Server.verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET)

    assert_equal payload.fetch(:padding), verified.fetch(:padding)
  end

  def test_verify_foil_token_rejects_payload_past_size_cap
    payload = load_fixture("sealed-token/vector.v1.json").fetch(:payload).merge(padding: "a" * (2 * 1024 * 1024))

    error = assert_raises(Foil::Server::TokenVerificationError) do
      Foil::Server.verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET)
    end
    assert_equal "Foil token payload is too large.", error.message
  end

  def test_verify_foil_token_requires_secret
    fixture = load_fixture("sealed-token/vector.v1.json")
    original = ENV.delete("FOIL_SECRET_KEY")

    assert_raises(Foil::Server::ConfigurationError) do
      Foil::Server.verify_foil_token(fixture.fetch(:token))
    end
  ensure
    ENV["FOIL_SECRET_KEY"] = original if original
  end
end
