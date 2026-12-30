require "cgi"
require "json"
require "net/http"
require "uri"

module Foil
  module Server
    class Client
      DEFAULT_BASE_URL = "https://api.usefoil.com".freeze
      DEFAULT_TIMEOUT = 30
      # Server default for evaluate's timeout_ms, and the margin the HTTP timeout keeps above it.
      EVALUATE_DEFAULT_WAIT_MS = 5000
      EVALUATE_TIMEOUT_MARGIN_MS = 10_000
      SDK_CLIENT_HEADER = "foil-server-ruby/0.1.0".freeze

      attr_reader :feedback, :sessions, :fingerprints, :organizations, :webhooks, :timeout

      def initialize(secret_key: ENV["FOIL_SECRET_KEY"], base_url: DEFAULT_BASE_URL, timeout: DEFAULT_TIMEOUT, user_agent: nil, transport: nil)
        @secret_key = secret_key
        @base_url = base_url
        @timeout = timeout
        @user_agent = user_agent
        @transport = transport

        @feedback = FeedbackResource.new(self)
        @sessions = SessionsResource.new(self)
        @fingerprints = FingerprintsResource.new(self)
        @organizations = OrganizationsResource.new(self)
        @webhooks = WebhooksResource.new(self)
      end

      def request_json(method, path, query: {}, body: nil, expect_content: true, timeout: @timeout)
        url = build_url(path, query)
        headers = {
          "Accept" => "application/json",
          "X-Foil-Client" => SDK_CLIENT_HEADER
        }
        headers["User-Agent"] = @user_agent if @user_agent
        headers["Content-Type"] = "application/json" if body
        apply_auth_headers(headers)

        status, response_headers, response_body =
          if @transport
            @transport.call(method: method, url: url.to_s, headers: headers, body: body.nil? ? nil : JSON.dump(body))
          else
            perform_http_request(method, url, headers, body, timeout)
          end

        request_id = header_value(response_headers, "x-request-id")

        if status >= 400
          retry_after = parse_retry_after(response_headers)
          payload = parse_json(response_body)
          if payload.is_a?(Hash) && payload[:error].is_a?(Hash)
            error = payload[:error]
            details = error[:details].is_a?(Hash) ? error[:details] : {}
            raise ApiError.new(
              status: status,
              code: error[:code] || "request.failed",
              message: error[:message] || response_body.to_s,
              request_id: request_id || error[:request_id],
              field_errors: details[:fields] || [],
              docs_url: error[:docs_url],
              body: payload,
              retry_after: retry_after
            )
          end

          raise ApiError.new(status: status, code: "request.failed", message: response_body.to_s, request_id: request_id, body: payload, retry_after: retry_after)
        end

        return {} unless expect_content
        payload = parse_json(response_body.to_s)
        unless payload.is_a?(Hash) && !payload[:data].nil?
          raise ApiError.new(status: status, code: "response.invalid_json",
                             message: "Foil API returned an invalid response envelope.", request_id: request_id)
        end
        payload
      end

      # Seconds to allow an evaluate call: the configured timeout, or the server's long-poll
      # (timeout_ms, default 5000) plus a margin, whichever is longer.
      def evaluate_timeout(timeout_ms)
        return nil if @timeout.nil?

        long_poll_seconds = ((timeout_ms || EVALUATE_DEFAULT_WAIT_MS) + EVALUATE_TIMEOUT_MARGIN_MS) / 1000.0
        [@timeout, long_poll_seconds].max
      end

      def perform_http_request(method, url, headers, body, timeout = @timeout)
        http = Net::HTTP.new(url.host, url.port)
        http.use_ssl = (url.scheme == "https")
        http.read_timeout = timeout
        http.open_timeout = timeout

        request_class = case method
        when "GET" then Net::HTTP::Get
        when "POST" then Net::HTTP::Post
        when "PATCH" then Net::HTTP::Patch
        when "DELETE" then Net::HTTP::Delete
        else
          raise ArgumentError, "Unsupported method #{method}"
        end

        request = request_class.new(url)
        headers.each { |key, value| request[key] = value }
        request.body = JSON.dump(body) if body

        response = http.request(request)
        [response.code.to_i, response.to_hash.transform_values { |value| Array(value).first }, response.body.to_s]
      end
      private :perform_http_request

      def build_url(path, query)
        url = URI.join(@base_url.end_with?("/") ? @base_url : "#{@base_url}/", path.sub(%r{\A/}, ""))
        compact_query = query.each_with_object({}) do |(key, value), memo|
          memo[key] = value unless value.nil?
        end
        url.query = URI.encode_www_form(compact_query) unless compact_query.empty?
        url
      end
      private :build_url

      def header_value(headers, key)
        return nil unless headers.respond_to?(:each_pair)

        _, value = headers.each_pair.find { |name, _| name.to_s.casecmp?(key) }
        Array(value).first
      end
      private :header_value

      # Retry-After in whole seconds. Header names are matched case-insensitively; an
      # HTTP-date, a negative or fractional value, or a missing header gives nil.
      def parse_retry_after(headers)
        value = header_value(headers, "retry-after").to_s.strip
        /\A\d+\z/.match?(value) ? value.to_i : nil
      end
      private :parse_retry_after

      def parse_json(body)
        data = JSON.parse(body)
        deep_symbolize(data)
      rescue JSON::ParserError
        {}
      end
      private :parse_json

      def deep_symbolize(value)
        case value
        when Array
          value.map { |item| deep_symbolize(item) }
        when Hash
          value.each_with_object({}) do |(key, item), memo|
            memo[key.to_sym] = deep_symbolize(item)
          end
        else
          value
        end
      end
      private :deep_symbolize

      def apply_auth_headers(headers)
        raise ConfigurationError, "Missing Foil secret key. Pass secret_key explicitly or set FOIL_SECRET_KEY." if @secret_key.nil? || @secret_key.empty?

        headers["Authorization"] = "Bearer #{@secret_key}"
      end
      private :apply_auth_headers
    end

    class BaseResource
      def initialize(client)
        @client = client
      end

      private

      def list_result(payload)
        ListResult.new(
          items: payload[:data],
          limit: payload.fetch(:pagination).fetch(:limit),
          has_more: payload.fetch(:pagination).fetch(:has_more),
          next_cursor: payload.fetch(:pagination)[:next_cursor]
        )
      end
    end

    class FeedbackBatchesResource < BaseResource
      def create(body)
        @client.request_json("POST", "/v1/feedback/batches", body: body)[:data]
      end

      def get(id)
        @client.request_json("GET", "/v1/feedback/batches/#{CGI.escape(id).gsub("+", "%20")}")[:data]
      end

      def retract(id)
        @client.request_json("DELETE", "/v1/feedback/batches/#{CGI.escape(id).gsub("+", "%20")}")[:data]
      end

      def append(id, body)
        @client.request_json("POST", "/v1/feedback/batches/#{CGI.escape(id).gsub("+", "%20")}/items", body: body)[:data]
      end

      def list(include_retracted: nil, since: nil, until_time: nil, limit: nil, cursor: nil)
        payload = @client.request_json("GET", "/v1/feedback/batches", query: {
          include_retracted: include_retracted,
          since: since,
          until: until_time,
          limit: limit,
          cursor: cursor
        })
        list_result(payload)
      end
    end

    class FeedbackResource < BaseResource
      attr_reader :batches

      def initialize(client)
        super(client)
        @batches = FeedbackBatchesResource.new(client)
      end

      def create(body)
        @client.request_json("POST", "/v1/feedback", body: body)[:data]
      end

      def get(id)
        @client.request_json("GET", "/v1/feedback/#{CGI.escape(id).gsub("+", "%20")}")[:data]
      end

      def retract(id)
        @client.request_json("DELETE", "/v1/feedback/#{CGI.escape(id).gsub("+", "%20")}")[:data]
      end

      def list(session_id: nil, client_session_id: nil, client_user_id: nil, visitor_id: nil, batch_id: nil, label: nil, area: nil, assessment: nil, include_retracted: nil, since: nil, until_time: nil, limit: nil, cursor: nil)
        payload = @client.request_json("GET", "/v1/feedback", query: {
          session_id: session_id,
          client_session_id: client_session_id,
          client_user_id: client_user_id,
          visitor_id: visitor_id,
          batch_id: batch_id,
          label: label,
          area: area,
          assessment: assessment,
          include_retracted: include_retracted,
          since: since,
          until: until_time,
          limit: limit,
          cursor: cursor
        })
        list_result(payload)
      end
    end

    class SessionsResource < BaseResource
      def list(limit: nil, cursor: nil, verdict: nil, search: nil, client_user_id: nil, client_application_id: nil, client_session_id: nil)
        payload = @client.request_json("GET", "/v1/sessions", query: {
          limit: limit,
          cursor: cursor,
          verdict: verdict,
          search: search,
          client_user_id: client_user_id,
          client_application_id: client_application_id,
          client_session_id: client_session_id
        })
        list_result(payload)
      end

      def get(session_id)
        @client.request_json("GET", "/v1/sessions/#{CGI.escape(session_id)}")[:data]
      end

      # Returns the session with its decision, waiting up to timeout_ms on the server.
      # Client identifiers are only sent when given; use the clear_client_* methods to clear them.
      # Not retried automatically: the call saves identifiers and counts toward usage.
      def evaluate(session_id, wait_for: nil, timeout_ms: nil, client_user_id: nil, client_application_id: nil, client_session_id: nil)
        body = {
          wait_for: wait_for,
          timeout_ms: timeout_ms,
          client_user_id: client_user_id,
          client_application_id: client_application_id,
          client_session_id: client_session_id
        }.reject { |_key, value| value.nil? }

        payload = @client.request_json(
          "POST",
          "/v1/sessions/#{CGI.escape(session_id)}/evaluate",
          body: body,
          timeout: @client.evaluate_timeout(timeout_ms)
        )
        normalize_evaluation(payload[:data])
      end

      def attach_client_user(session_id, client_user_id)
        @client.request_json("PATCH", "/v1/sessions/#{CGI.escape(session_id)}", body: {
          client_user_id: client_user_id
        })[:data]
      end

      def clear_client_user(session_id)
        @client.request_json("PATCH", "/v1/sessions/#{CGI.escape(session_id)}", body: {
          client_user_id: nil
        })[:data]
      end

      def attach_client_application(session_id, client_application_id)
        @client.request_json("PATCH", "/v1/sessions/#{CGI.escape(session_id)}", body: {
          client_application_id: client_application_id
        })[:data]
      end

      def clear_client_application(session_id)
        @client.request_json("PATCH", "/v1/sessions/#{CGI.escape(session_id)}", body: {
          client_application_id: nil
        })[:data]
      end

      def attach_client_session(session_id, client_session_id)
        @client.request_json("PATCH", "/v1/sessions/#{CGI.escape(session_id)}", body: {
          client_session_id: client_session_id
        })[:data]
      end

      def clear_client_session(session_id)
        @client.request_json("PATCH", "/v1/sessions/#{CGI.escape(session_id)}", body: {
          client_session_id: nil
        })[:data]
      end

      def iter(limit: nil, verdict: nil, search: nil, client_user_id: nil, client_application_id: nil, client_session_id: nil)
        Enumerator.new do |yielder|
          cursor = nil
          loop do
            page = list(
              limit: limit,
              cursor: cursor,
              verdict: verdict,
              search: search,
              client_user_id: client_user_id,
              client_application_id: client_application_id,
              client_session_id: client_session_id
            )
            page.items.each { |item| yielder << item }
            break unless page.has_more && page.next_cursor

            cursor = page.next_cursor
          end
        end
      end

      private

      # Anomaly sides may omit reasons; present them as an empty list.
      def normalize_evaluation(evaluation)
        anomaly = evaluation.is_a?(Hash) && evaluation[:decision].is_a?(Hash) ? evaluation[:decision][:anomaly] : nil
        return evaluation unless anomaly.is_a?(Hash)

        %i[device network].each do |side|
          anomaly[side][:reasons] ||= [] if anomaly[side].is_a?(Hash)
        end
        evaluation
      end
    end

    class FingerprintsResource < BaseResource
      def list(limit: nil, cursor: nil, search: nil, sort: nil)
        payload = @client.request_json("GET", "/v1/fingerprints", query: {
          limit: limit,
          cursor: cursor,
          search: search,
          sort: sort
        })
        list_result(payload)
      end

      def get(visitor_id)
        @client.request_json("GET", "/v1/fingerprints/#{CGI.escape(visitor_id)}")[:data]
      end

      def iter(limit: nil, search: nil, sort: nil)
        Enumerator.new do |yielder|
          cursor = nil
          loop do
            page = list(limit: limit, cursor: cursor, search: search, sort: sort)
            page.items.each { |item| yielder << item }
            break unless page.has_more && page.next_cursor

            cursor = page.next_cursor
          end
        end
      end
    end

    class ApiKeysResource < BaseResource
      # `allowed_ips` and `expires_at` apply to secret keys only: up to 100 IP addresses or CIDR
      # ranges, and a future RFC 3339 time with a time zone.
      def create(organization_id, name:, type: nil, environment: nil, client_target: nil, allowed_origins: nil, scopes: nil, allowed_ips: nil, expires_at: nil)
        payload = @client.request_json("POST", "/v1/organizations/#{CGI.escape(organization_id)}/api-keys", body: compact({
          name: name,
          type: type,
          environment: environment,
          client_target: client_target,
          allowed_origins: allowed_origins,
          scopes: scopes,
          allowed_ips: allowed_ips,
          expires_at: expires_at
        }))
        payload[:data]
      end

      def list(organization_id, limit: nil, cursor: nil)
        payload = @client.request_json("GET", "/v1/organizations/#{CGI.escape(organization_id)}/api-keys", query: {
          limit: limit,
          cursor: cursor
        })
        list_result(payload)
      end

      # Arguments left nil are unchanged. Pass `allowed_ips: []` to let a secret key work from any
      # address, and use `clear_expires_at` to remove its expiry.
      def update(organization_id, key_id, name: nil, allowed_origins: nil, scopes: nil, allowed_ips: nil, expires_at: nil)
        @client.request_json("PATCH", "/v1/organizations/#{CGI.escape(organization_id)}/api-keys/#{CGI.escape(key_id)}", body: compact({
          name: name,
          allowed_origins: allowed_origins,
          scopes: scopes,
          allowed_ips: allowed_ips,
          expires_at: expires_at
        }))[:data]
      end

      def clear_expires_at(organization_id, key_id)
        @client.request_json("PATCH", "/v1/organizations/#{CGI.escape(organization_id)}/api-keys/#{CGI.escape(key_id)}", body: {
          expires_at: nil
        })[:data]
      end

      def revoke(organization_id, key_id)
        @client.request_json("DELETE", "/v1/organizations/#{CGI.escape(organization_id)}/api-keys/#{CGI.escape(key_id)}")[:data]
      end

      def rotate(organization_id, key_id)
        payload = @client.request_json("POST", "/v1/organizations/#{CGI.escape(organization_id)}/api-keys/#{CGI.escape(key_id)}/rotations")
        payload[:data]
      end

      private

      def compact(hash)
        hash.reject { |_key, value| value.nil? }
      end
    end

    class OrganizationsResource < BaseResource
      attr_reader :api_keys

      def initialize(client)
        super(client)
        @api_keys = ApiKeysResource.new(client)
      end

      def create(name:, slug:)
        @client.request_json("POST", "/v1/organizations", body: { name: name, slug: slug })[:data]
      end

      def get(organization_id)
        @client.request_json("GET", "/v1/organizations/#{CGI.escape(organization_id)}")[:data]
      end

      def update(organization_id, name: nil, status: nil)
        @client.request_json("PATCH", "/v1/organizations/#{CGI.escape(organization_id)}", body: {
          name: name,
          status: status
        }.reject { |_key, value| value.nil? })[:data]
      end
    end

    class WebhooksResource < BaseResource
      def list_endpoints(organization_id)
        payload = @client.request_json("GET", "/v1/organizations/#{CGI.escape(organization_id)}/webhooks/endpoints")
        list_result(payload)
      end

      def create_endpoint(organization_id, name:, url:, event_types:)
        @client.request_json("POST", "/v1/organizations/#{CGI.escape(organization_id)}/webhooks/endpoints", body: {
          name: name,
          url: url,
          event_types: event_types
        })[:data]
      end

      def update_endpoint(organization_id, endpoint_id, **updates)
        @client.request_json("PATCH", "/v1/organizations/#{CGI.escape(organization_id)}/webhooks/endpoints/#{CGI.escape(endpoint_id)}", body: updates)[:data]
      end

      def disable_endpoint(organization_id, endpoint_id)
        @client.request_json("DELETE", "/v1/organizations/#{CGI.escape(organization_id)}/webhooks/endpoints/#{CGI.escape(endpoint_id)}")[:data]
      end

      def rotate_secret(organization_id, endpoint_id)
        @client.request_json("POST", "/v1/organizations/#{CGI.escape(organization_id)}/webhooks/endpoints/#{CGI.escape(endpoint_id)}/rotations")[:data]
      end

      def send_test(organization_id, endpoint_id)
        @client.request_json("POST", "/v1/organizations/#{CGI.escape(organization_id)}/webhooks/endpoints/#{CGI.escape(endpoint_id)}/test")[:data]
      end

      def list_events(organization_id, endpoint_id: nil, type: nil, limit: nil)
        payload = @client.request_json("GET", "/v1/organizations/#{CGI.escape(organization_id)}/events", query: {
          endpoint_id: endpoint_id,
          type: type,
          limit: limit
        })
        list_result(payload)
      end

      def retrieve_event(organization_id, event_id)
        @client.request_json("GET", "/v1/organizations/#{CGI.escape(organization_id)}/events/#{CGI.escape(event_id)}")[:data]
      end
    end
  end
end
