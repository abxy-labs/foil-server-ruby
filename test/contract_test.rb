require_relative "test_helper"

class ContractTest < Minitest::Test
  def strip_examples(value)
    case value
    when Array
      value.map { |item| strip_examples(item) }
    when Hash
      value.each_with_object({}) do |(key, item), result|
        next if key == "example"

        result[key] = strip_examples(item)
      end
    else
      value
    end
  end

  def spec
    @spec ||= JSON.parse(File.read(File.join(__dir__, "..", "spec", "openapi.json")))
  end

  def test_only_supported_public_paths_are_exposed
    expected = [
      "/v1/feedback",
      "/v1/feedback/batches",
      "/v1/feedback/batches/{batchId}",
      "/v1/feedback/batches/{batchId}/items",
      "/v1/feedback/{feedbackId}",
      "/v1/fingerprints",
      "/v1/fingerprints/{visitorId}",
      "/v1/organizations",
      "/v1/organizations/{organizationId}",
      "/v1/organizations/{organizationId}/api-keys",
      "/v1/organizations/{organizationId}/api-keys/{keyId}",
      "/v1/organizations/{organizationId}/api-keys/{keyId}/rotations",
      "/v1/organizations/{organizationId}/events",
      "/v1/organizations/{organizationId}/events/{eventId}",
      "/v1/organizations/{organizationId}/webhooks/endpoints",
      "/v1/organizations/{organizationId}/webhooks/endpoints/{endpointId}",
      "/v1/organizations/{organizationId}/webhooks/endpoints/{endpointId}/rotations",
      "/v1/organizations/{organizationId}/webhooks/endpoints/{endpointId}/test",
      "/v1/sessions",
      "/v1/sessions/{sessionId}",
      "/v1/sessions/{sessionId}/evaluate"
    ]

    assert_equal expected.sort, spec.fetch("paths").keys.sort
  end

  def test_expected_success_fixtures_exist
    paths = [
      "api/sessions/list.json",
      "api/sessions/list-split-only.json",
      "api/sessions/detail.json",
      "api/sessions/detail-split-only.json",
      "api/sessions/evaluate-ready.json",
      "api/sessions/evaluate-pending.json",
      "errors/rate-limited.json",
      "api/fingerprints/list.json",
      "api/fingerprints/detail.json",
      "api/organizations/organization.json",
      "api/organizations/organization-create.json",
      "api/organizations/organization-update.json",
      "api/organizations/api-key-create.json",
      "api/organizations/api-key-list.json",
      "api/organizations/api-key-update.json",
      "api/organizations/api-key-rotate.json",
      "api/organizations/api-key-revoke.json"
    ]

    paths.each do |relative_path|
      assert File.exist?(File.join(__dir__, "..", "spec", "fixtures", relative_path)), "missing fixture #{relative_path}"
    end
  end

  def test_legacy_decision_fields_are_optional_and_deprecated
    schemas = spec.fetch("components").fetch("schemas")
    legacy = {
      "Decision" => [schemas.fetch("Decision"), %w[verdict risk_score manipulation]],
      "SessionDetailDecision" => [schemas.fetch("SessionDetailDecision"), %w[automation_status risk_score]],
      "SessionResultPersistedPayload.decision" => [
        schemas.fetch("SessionResultPersistedPayload").fetch("properties").fetch("decision"),
        %w[verdict risk_score score manipulation]
      ]
    }

    legacy.each do |name, (schema, fields)|
      fields.each do |field|
        refute_includes schema.fetch("required", []), field, "#{name}.#{field}"
        assert_equal true, schema.fetch("properties").fetch(field)["deprecated"], "#{name}.#{field}"
      end
    end
  end

  def test_schema_constraints_are_tightened_for_sdk_consumers
    schemas = spec.fetch("components").fetch("schemas")

    assert_equal "^sid_[0123456789abcdefghjkmnpqrstvwxyz]{26}$", schemas.fetch("SessionId").fetch("pattern")
    assert_equal "^vid_[0123456789abcdefghjkmnpqrstvwxyz]{26}$", schemas.fetch("FingerprintId").fetch("pattern")
    assert_equal "^org_[0123456789abcdefghjkmnpqrstvwxyz]{26}$", schemas.fetch("OrganizationId").fetch("pattern")
    assert_equal "^key_[0123456789abcdefghjkmnpqrstvwxyz]{26}$", schemas.fetch("ApiKeyId").fetch("pattern")

    assert_equal({ "$ref" => "#/components/schemas/SessionId" }, strip_examples(schemas.fetch("SessionSummary").fetch("properties").fetch("id")))
    assert_equal(
      {
        "type" => ["string", "null"],
        "maxLength" => 256,
        "description" => "Customer-supplied identifier for the end user associated with this Foil session. Set with PATCH /v1/sessions/{sessionId}."
      },
      strip_examples(schemas.fetch("SessionSummary").fetch("properties").fetch("client_user_id"))
    )
    assert_equal(
      {
        "type" => ["string", "null"],
        "maxLength" => 256,
        "description" => "Customer-supplied identifier for the application or organization on your platform that this Foil session belongs to. Set with PATCH /v1/sessions/{sessionId}."
      },
      strip_examples(schemas.fetch("SessionSummary").fetch("properties").fetch("client_application_id"))
    )
    assert_includes schemas.fetch("SessionSummary").fetch("required"), "client_application_id"
    assert_equal(
      {
        "type" => ["string", "null"],
        "maxLength" => 256,
        "description" => "Customer-supplied identifier for the session, checkout or visit in your own system that this Foil session belongs to. Set with PATCH /v1/sessions/{sessionId}."
      },
      strip_examples(schemas.fetch("SessionSummary").fetch("properties").fetch("client_session_id"))
    )
    assert_includes schemas.fetch("SessionSummary").fetch("required"), "client_session_id"
    assert_includes schemas.fetch("UpdateSessionRequest").fetch("properties").keys, "client_user_id"
    assert_includes schemas.fetch("UpdateSessionRequest").fetch("properties").keys, "client_application_id"
    assert_includes schemas.fetch("UpdateSessionRequest").fetch("properties").keys, "client_session_id"
    list_sessions_params = spec.fetch("paths").fetch("/v1/sessions").fetch("get").fetch("parameters").map { |parameter| parameter.fetch("name") }
    %w[limit cursor verdict search client_user_id client_application_id client_session_id].each do |name|
      assert_includes list_sessions_params, name
    end
    assert_equal({ "$ref" => "#/components/schemas/OrganizationStatus" }, strip_examples(schemas.fetch("Organization").fetch("properties").fetch("status")))
    assert_equal({ "$ref" => "#/components/schemas/ApiKeyStatus" }, strip_examples(schemas.fetch("ApiKey").fetch("properties").fetch("status")))
    assert_equal "#/components/schemas/KnownPublicErrorCode", schemas.fetch("PublicError").fetch("properties").fetch("code").fetch("x-foil-known-values-ref")
    assert_equal ["active", "suspended", "deleted"], schemas.fetch("OrganizationStatus").fetch("enum")
    assert_equal ["active", "rotating", "revoked"], schemas.fetch("ApiKeyStatus").fetch("enum")
    %w[client_user_id client_application_id client_session_id decision highlights attribution web_bot_auth network runtime_integrity visitor_fingerprint connection_fingerprint previous_decisions request browser device analysis_coverage signals_fired client_telemetry].each do |field|
      assert_includes schemas.fetch("SessionDetail").fetch("required"), field
    end
    assert_equal(
      { "$ref" => "#/components/schemas/SessionDetailRequest" },
      strip_examples(schemas.fetch("SessionDetail").fetch("properties").fetch("request"))
    )
    assert_equal(
      { "$ref" => "#/components/schemas/SessionClientTelemetry" },
      strip_examples(schemas.fetch("SessionDetail").fetch("properties").fetch("client_telemetry"))
    )
    assert_equal(
      { "anyOf" => [{ "$ref" => "#/components/schemas/SessionAttribution" }, { "type" => "null" }] },
      strip_examples(schemas.fetch("SessionDetail").fetch("properties").fetch("attribution"))
    )
    assert_equal(
      { "type" => "array", "items" => { "$ref" => "#/components/schemas/SessionSignalFired" } },
      strip_examples(schemas.fetch("SessionDetail").fetch("properties").fetch("signals_fired"))
    )
    assert_equal "string", schemas.fetch("SessionSignalFired").fetch("properties").fetch("signal").fetch("type")
    %w[type allowed_origins scopes key_preview last_used_at rate_limit rotated_at revoked_at grace_expires_at].each do |field|
      assert_includes schemas.fetch("ApiKey").fetch("required"), field
    end
    assert_includes schemas.fetch("IssuedApiKey").fetch("required"), "revealed_key"
    refute_includes schemas.keys, "CollectBatchResponse"
  end

  def test_public_operations_have_stable_ids_and_tags
    assert_equal "listSessions", spec.fetch("paths").fetch("/v1/sessions").fetch("get").fetch("operationId")
    assert_equal ["Sessions"], spec.fetch("paths").fetch("/v1/sessions").fetch("get").fetch("tags")
    assert_equal "updateSession", spec.fetch("paths").fetch("/v1/sessions/{sessionId}").fetch("patch").fetch("operationId")
    assert_equal ["Sessions"], spec.fetch("paths").fetch("/v1/sessions/{sessionId}").fetch("patch").fetch("tags")
    assert_equal "evaluateSession", spec.fetch("paths").fetch("/v1/sessions/{sessionId}/evaluate").fetch("post").fetch("operationId")
    assert_equal ["Sessions"], spec.fetch("paths").fetch("/v1/sessions/{sessionId}/evaluate").fetch("post").fetch("tags")
    assert_equal(
      %w[wait_for timeout_ms client_user_id client_application_id client_session_id],
      spec.fetch("components").fetch("schemas").fetch("SessionEvaluateRequest").fetch("properties").keys
    )
    assert_equal "getVisitorFingerprint", spec.fetch("paths").fetch("/v1/fingerprints/{visitorId}").fetch("get").fetch("operationId")
    assert_equal ["Visitor fingerprints"], spec.fetch("paths").fetch("/v1/fingerprints/{visitorId}").fetch("get").fetch("tags")
    assert_equal "updateOrganization", spec.fetch("paths").fetch("/v1/organizations/{organizationId}").fetch("patch").fetch("operationId")
    assert_equal ["Organizations"], spec.fetch("paths").fetch("/v1/organizations/{organizationId}").fetch("patch").fetch("tags")
    assert_equal "updateOrganizationApiKey", spec.fetch("paths").fetch("/v1/organizations/{organizationId}/api-keys/{keyId}").fetch("patch").fetch("operationId")
    assert_equal ["API Keys"], spec.fetch("paths").fetch("/v1/organizations/{organizationId}/api-keys/{keyId}").fetch("patch").fetch("tags")
    assert_equal "rotateOrganizationApiKey", spec.fetch("paths").fetch("/v1/organizations/{organizationId}/api-keys/{keyId}/rotations").fetch("post").fetch("operationId")
    assert_equal ["API Keys"], spec.fetch("paths").fetch("/v1/organizations/{organizationId}/api-keys/{keyId}/rotations").fetch("post").fetch("tags")
  end
end
