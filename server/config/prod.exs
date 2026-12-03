import Config

# Force using SSL in production. This also sets the "strict-security-transport" header,
# known as HSTS. If you have a health check endpoint, you may want to exclude it below.
# Note `:force_ssl` is required to be set at compile-time.
config :cennad, CennadWeb.Endpoint,
  force_ssl: [
    rewrite_on: [:x_forwarded_proto],
    exclude: [
      paths: ["/api/v1/health"],
      hosts: ["localhost", "127.0.0.1"]
    ]
  ]

# Fail-closed registration in production; control reverse-proxy IP extraction via runtime TRUST_PROXY_HEADERS
config :cennad,
  allow_registration_default: false

# Do not print debug messages in production
config :logger, level: :info

# Runtime production configuration, including reading
# of environment variables, is done on config/runtime.exs.
