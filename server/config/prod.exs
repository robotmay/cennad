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

# Fail-closed registration & trusted reverse-proxy IP extraction in production
config :cennad,
  allow_registration_default: false,
  trust_proxy_headers: true

# Do not print debug messages in production
config :logger, level: :info

# Runtime production configuration, including reading
# of environment variables, is done on config/runtime.exs.
