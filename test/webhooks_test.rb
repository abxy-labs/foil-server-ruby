require_relative "test_helper"

class WebhooksTest < Minitest::Test
  def fixture
    @fixture ||= JSON.parse(File.read(File.join(__dir__, "..", "spec", "fixtures", "webhooks", "signature.json")))
  end

  def verify(**overrides)
    Foil::Server::Webhooks.verify_webhook_signature(
      **{
        secret: fixture["secret"],
        timestamp: fixture["timestamp"],
        raw_body: fixture["raw_body"],
        signature: fixture["signature"],
        now_seconds: fixture["now_seconds"]
      }.merge(overrides)
    )
  end

  def test_valid_signature_verifies
    assert verify
  end

  def test_tampered_signature_body_or_secret_is_rejected
    refute verify(signature: fixture["invalid_signature"])
    refute verify(signature: "short")
    refute verify(raw_body: "#{fixture["raw_body"]} ")
    refute verify(secret: "whsec_other")
  end

  def test_empty_secret_is_rejected
    signature = OpenSSL::HMAC.hexdigest("SHA256", "", "#{fixture["timestamp"]}.#{fixture["raw_body"]}")
    refute verify(secret: "", signature: signature)
    refute verify(secret: nil, signature: signature)
  end

  def test_expired_and_malformed_timestamps_are_rejected
    refute verify(timestamp: fixture["expired_timestamp"])
    refute verify(timestamp: "not-a-timestamp")
    refute verify(timestamp: nil)
  end

  def test_custom_max_age_is_honored
    assert verify(now_seconds: fixture["now_seconds"] + 600, max_age_seconds: 900)
  end

  def test_parse_session_result_persisted_event
    event = Foil::Server::Webhooks.parse_webhook_event(fixture["raw_body"])

    assert_equal "webhook_event", event[:object]
    assert_equal "session.result.persisted", event[:type]
    assert_equal "wevt_0123456789abcdef0123456789abcdef", event[:id]
    assert_equal "sid_0123456789abcdefghjkmnpqrs", event[:data][:session][:id]
  end

  def test_parse_webhook_test_event
    event = Foil::Server::Webhooks.parse_webhook_event(JSON.dump(
      id: "wevt_0123456789abcdefghjkmnpqrs",
      object: "webhook_event",
      type: "webhook.test",
      created: "2026-04-27T00:00:00.000Z",
      data: {}
    ))

    assert_equal "webhook.test", event[:type]
  end

  def session_result_body(decision)
    JSON.dump(
      id: "wevt_0123456789abcdef0123456789abcdef",
      object: "webhook_event",
      type: "session.result.persisted",
      created: "2026-03-24T20:00:05.000Z",
      data: {
        object: "session_result",
        session: { id: "sid_0123456789abcdefghjkmnpqrs" },
        event: {
          id: "evt_23456789abcdefghjkmnpqrstv",
          scoring_event_id: "1842",
          phase: "behavioral",
          is_provisional: false,
          persisted_at: "2026-03-24T20:00:05.000Z"
        },
        decision: decision,
        visitor_fingerprint: nil,
        device_cluster: nil,
        request: {},
        score_breakdown: {},
        signals: [],
        attribution: {}
      }
    )
  end

  def test_session_result_decision_carries_automation_and_anomaly_scores
    base = { verdict: "bot", risk_score: 94, score: 0.94, manipulation: nil }
    automation = { verdict: "bot", score: 97 }
    anomaly = {
      level: "elevated",
      score: 72,
      device: { level: "elevated", score: 72 },
      network: { level: "notice", score: 31 }
    }
    raw_body = session_result_body(base.merge(automation: automation, anomaly: anomaly))
    timestamp = fixture["timestamp"]
    signature = OpenSSL::HMAC.hexdigest("SHA256", fixture["secret"], "#{timestamp}.#{raw_body}")

    event = Foil::Server.verify_and_parse_webhook_event(
      secret: fixture["secret"],
      timestamp: timestamp,
      raw_body: raw_body,
      signature: signature,
      now_seconds: fixture["now_seconds"]
    )
    decision = event[:data][:decision]
    assert_equal automation, decision[:automation]
    assert_equal anomaly, decision[:anomaly]
    assert_equal 94, decision[:risk_score]

    decision = Foil::Server.parse_webhook_event(session_result_body(base.merge(automation: nil, anomaly: nil)))[:data][:decision]
    assert decision.key?(:automation)
    assert_nil decision[:automation]
    assert_nil decision[:anomaly]

    decision = Foil::Server.parse_webhook_event(session_result_body(base))[:data][:decision]
    refute decision.key?(:automation)
    assert_nil decision[:anomaly]
    assert_equal "bot", decision[:verdict]
  end

  def test_split_only_session_result_decision_omits_legacy_fields
    automation = { verdict: "bot", score: 97 }
    anomaly = {
      level: "elevated",
      score: 72,
      device: { level: "elevated", score: 72 },
      network: { level: "notice", score: 31 }
    }
    raw_body = session_result_body(automation: automation, anomaly: anomaly)
    timestamp = fixture["timestamp"]
    signature = OpenSSL::HMAC.hexdigest("SHA256", fixture["secret"], "#{timestamp}.#{raw_body}")

    decision = Foil::Server.verify_and_parse_webhook_event(
      secret: fixture["secret"],
      timestamp: timestamp,
      raw_body: raw_body,
      signature: signature,
      now_seconds: fixture["now_seconds"]
    )[:data][:decision]

    assert_equal({ automation: automation, anomaly: anomaly }, decision)
    %i[verdict risk_score score manipulation].each do |field|
      refute decision.key?(field)
      assert_nil decision[field]
    end
  end

  def test_parse_rejects_unsupported_or_malformed_events
    base = {
      id: "wevt_0123456789abcdefghjkmnpqrs",
      object: "webhook_event",
      type: "session.result.persisted",
      created: "2026-04-27T00:00:00.000Z",
      data: {}
    }

    assert_raises(ArgumentError) { Foil::Server::Webhooks.parse_webhook_event(JSON.dump(base.merge(type: "unknown.event"))) }
    assert_raises(ArgumentError) { Foil::Server::Webhooks.parse_webhook_event(JSON.dump(base.merge(type: "session.fingerprint.calculated"))) }
    assert_raises(ArgumentError) { Foil::Server::Webhooks.parse_webhook_event(JSON.dump(base.merge(object: "event"))) }
    assert_raises(ArgumentError) { Foil::Server::Webhooks.parse_webhook_event(JSON.dump(base.merge(data: []))) }
    assert_raises(ArgumentError) { Foil::Server::Webhooks.parse_webhook_event(JSON.dump([base])) }
  end

  def test_verify_and_parse_checks_signature_first
    event = Foil::Server::Webhooks.verify_and_parse_webhook_event(
      secret: fixture["secret"],
      timestamp: fixture["timestamp"],
      raw_body: fixture["raw_body"],
      signature: fixture["signature"],
      now_seconds: fixture["now_seconds"]
    )
    assert_equal "session.result.persisted", event[:type]

    error = assert_raises(ArgumentError) do
      Foil::Server::Webhooks.verify_and_parse_webhook_event(
        secret: fixture["secret"],
        timestamp: fixture["timestamp"],
        raw_body: fixture["raw_body"],
        signature: fixture["invalid_signature"],
        now_seconds: fixture["now_seconds"]
      )
    end
    assert_equal "Invalid Foil webhook signature", error.message
  end

  def test_helpers_are_available_on_the_top_level_module
    assert Foil::Server.verify_webhook_signature(
      secret: fixture["secret"],
      timestamp: fixture["timestamp"],
      raw_body: fixture["raw_body"],
      signature: fixture["signature"],
      now_seconds: fixture["now_seconds"]
    )
    assert_equal "session.result.persisted", Foil::Server.parse_webhook_event(fixture["raw_body"])[:type]
    assert_equal "session.result.persisted", Foil::Server.verify_and_parse_webhook_event(
      secret: fixture["secret"],
      timestamp: fixture["timestamp"],
      raw_body: fixture["raw_body"],
      signature: fixture["signature"],
      now_seconds: fixture["now_seconds"]
    )[:type]
  end
end
