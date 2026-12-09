module Foil
  module Server
    class ConfigurationError < StandardError; end

    class TokenVerificationError < StandardError; end

    class ApiError < StandardError
      # retry_after is the Retry-After header in whole seconds, or nil when it is absent
      # or not a non-negative integer.
      attr_reader :status, :code, :request_id, :field_errors, :docs_url, :body, :retry_after

      def initialize(status:, code:, message:, request_id: nil, field_errors: [], docs_url: nil, body: nil, retry_after: nil)
        super(message)
        @status = status
        @code = code
        @request_id = request_id
        @field_errors = field_errors
        @docs_url = docs_url
        @body = body
        @retry_after = retry_after
      end
    end
  end
end
