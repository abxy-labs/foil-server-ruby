# Foil Ruby Library

![Preview](https://img.shields.io/badge/status-preview-111827)
![Ruby 3.3+](https://img.shields.io/badge/ruby-3.3%2B-CC342D?logo=ruby&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-0f766e.svg)

The Foil Ruby library provides convenient access to the Foil API from applications written in Ruby. It includes a client for Sessions, visitor fingerprints, Organizations, Organization API key management, webhook endpoints, and sealed token verification.

The library also provides:

- a fast configuration path using `FOIL_SECRET_KEY`
- lazy helpers for cursor-based pagination
- structured API errors and built-in sealed token verification
- webhook endpoint management, test sends, event delivery history, and webhook signature verification

## Documentation

See the [Foil docs](https://usefoil.com/docs) and [API reference](https://usefoil.com/docs/api-reference/introduction).

## Installation

You don't need this source code unless you want to modify the gem. If you just want to use the package, run:

```bash
bundle add foil-server
```

## Requirements

- Ruby 3.3+

## Usage

Use `FOIL_SECRET_KEY` or `secret_key:`:

```ruby
require "foil/server"

client = Foil::Server::Client.new(secret_key: "sk_live_...")

page = client.sessions.list(verdict: "bot", limit: 25, client_user_id: "user_123", client_application_id: "app_123", client_session_id: "sess_123")
session = client.sessions.get("sid_0123456789abcdefghjkmnpqrs")
client.sessions.attach_client_user("sid_0123456789abcdefghjkmnpqrs", "user_123")
client.sessions.clear_client_user("sid_0123456789abcdefghjkmnpqrs")
client.sessions.attach_client_application("sid_0123456789abcdefghjkmnpqrs", "app_123")
client.sessions.clear_client_application("sid_0123456789abcdefghjkmnpqrs")
client.sessions.attach_client_session("sid_0123456789abcdefghjkmnpqrs", "sess_123")
client.sessions.clear_client_session("sid_0123456789abcdefghjkmnpqrs")

puts "#{session[:decision].dig(:automation, :verdict)} #{session[:highlights].first&.fetch(:summary, nil)}"
```

### Automation and anomaly scores

Each decision can carry an `automation` score (`verdict` and `score`) and an `anomaly` score (`level`, `score`, and `device` and `network` sides). You find them on session detail's `decision` and `previous_decisions`, on each listed session's `latest_decision`, on fingerprint activity, in the sealed token, and in `session.result.persisted` webhooks. Either can be `nil` or missing on older decisions, so read them with `dig`:

```ruby
session = client.sessions.get("sid_0123456789abcdefghjkmnpqrs")

puts session[:decision].dig(:automation, :verdict)
puts session[:decision].dig(:anomaly, :device, :level)
```

The legacy decision fields are deprecated: `verdict`, `risk_score` and `manipulation`, the webhook decision's `score`, and `automation_status` and `risk_score` on session detail decisions. Foil leaves them out for organizations that receive only the automation and anomaly scores, which includes every organization created after this change. If you still read them, use `[]` or `dig` rather than `fetch`, and move to `automation` and `anomaly`.

### Evaluate a session

Call `evaluate` from your server with the Foil session ID that your page or app sends you. Foil waits up to `timeout_ms` milliseconds (default 5000, at most 15000) for the result. Set `wait_for: "fingerprint"` to return as soon as the visitor fingerprint is known. You can attach your own identifiers in the same call.

```ruby
evaluation = client.sessions.evaluate(
  "sid_0123456789abcdefghjkmnpqrs",
  wait_for: "verdict",
  timeout_ms: 5000,
  client_user_id: "user_123"
)

if evaluation[:status] == "pending"
  # The result was not ready in time. Call evaluate again.
else
  puts "#{evaluation[:decision][:automation][:verdict]} #{evaluation[:decision][:anomaly][:level]}"
end
```

When `status == "pending"`, `decision` is `nil`. With `wait_for: "fingerprint"`, `decision` can also be `nil` on a ready response. For this call the built-in transport extends its HTTP timeout to `timeout_ms` plus 10 seconds when that is longer than your configured `timeout:`, so the request does not end before Foil answers. With a custom `transport:`, configure its read timeout to allow the same margin. The call is not retried automatically.

### Sealed token verification

```ruby
result = Foil::Server.safe_verify_foil_token(sealed_token, "sk_live_...")

if result[:ok]
  puts "#{result[:data][:decision].dig(:automation, :verdict)} #{result[:data][:decision].dig(:anomaly, :level)}"
else
  warn result[:error].message
end
```

### Pagination

```ruby
client.sessions.iter(search: "signup").each do |session|
  puts "#{session[:id]} #{session[:latest_decision].dig(:automation, :verdict)}"
end
```

### Visitor fingerprints

```ruby
fingerprint = client.fingerprints.get("vid_0123456789abcdefghjkmnpqrs")
puts fingerprint[:id]
```

### Organizations

```ruby
organization = client.organizations.get("org_0123456789abcdefghjkmnpqrs")
updated = client.organizations.update("org_0123456789abcdefghjkmnpqrs", name: "New Name")

puts updated[:name]
```

### Organization API keys

```ruby
created = client.organizations.api_keys.create("org_0123456789abcdefghjkmnpqrs", name: "Production", type: "secret", environment: "live")
client.organizations.api_keys.revoke("org_0123456789abcdefghjkmnpqrs", created[:id])
```

### Webhooks

```ruby
endpoint = client.webhooks.create_endpoint(
  "org_0123456789abcdefghjkmnpqrs",
  name: "Production alerts",
  url: "https://example.com/foil/webhook",
  event_types: ["session.result.persisted"]
)

events = client.webhooks.list_events(
  "org_0123456789abcdefghjkmnpqrs",
  endpoint_id: endpoint[:id],
  type: "session.result.persisted"
)

puts events.items.first[:webhook_deliveries].first[:status]
```

#### Verifying webhook deliveries

Every webhook delivery is signed with your endpoint's signing secret. Verify the `X-Foil-Timestamp` and `X-Foil-Signature` headers against the raw request body before trusting the payload:

```ruby
valid = Foil::Server.verify_webhook_signature(
  secret: ENV.fetch("FOIL_WEBHOOK_SECRET"),
  timestamp: request.headers["X-Foil-Timestamp"],
  raw_body: raw_body,
  signature: request.headers["X-Foil-Signature"]
)

# Verify and parse in one step. Raises ArgumentError if the signature is invalid or expired.
event = Foil::Server.verify_and_parse_webhook_event(
  secret: ENV.fetch("FOIL_WEBHOOK_SECRET"),
  timestamp: request.headers["X-Foil-Timestamp"],
  raw_body: raw_body,
  signature: request.headers["X-Foil-Signature"]
)

puts event[:data] if event[:type] == "session.result.persisted"

# Parse a payload you have already verified.
parsed = Foil::Server.parse_webhook_event(raw_body)
```

Signatures older than five minutes are rejected by default. Pass `max_age_seconds:` to change the tolerance.

### Error handling

```ruby
begin
  client.sessions.list(limit: 999)
rescue Foil::Server::ApiError => error
  warn "#{error.status} #{error.code} #{error.message}"
  warn "Retry in #{error.retry_after} seconds" if error.retry_after
end
```

`retry_after` holds the `Retry-After` header in seconds, or `nil` when the response has no such header or its value is not a whole number of seconds.

## Support

If you need help integrating Foil, start with [usefoil.com/docs](https://usefoil.com/docs).

### Feedback

Use a secret key with `feedback:write` to submit and retract feedback or `feedback:read` to list and retrieve it.

```ruby
item = { target: { session_id: session_id }, label: { name: "reviewed" }, external_id: "review-42" }
feedback = client.feedback.create(item)
page = client.feedback.list(session_id: session_id)
client.feedback.retract(feedback[:id])
```

Use `client.feedback.batches` to create, append to, list, get, or retract a batch. Each create or append accepts up to 10,000 items and 4 MiB. Supply an external ID per item when an append may be retried.
