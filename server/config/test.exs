import Config

# Configure your database
#
# The MIX_TEST_PARTITION environment variable can be used
# to provide built-in test partitioning in CI environment.
# Run `mix help test` for more information.
config :cennad, Cennad.Repo,
  username: "postgres",
  password: "postgres",
  hostname: "localhost",
  database: "cennad_test#{System.get_env("MIX_TEST_PARTITION")}",
  pool: Ecto.Adapters.SQL.Sandbox,
  pool_size: System.schedulers_online() * 2

# We don't run a server during test. If one is required,
# you can enable the server option below.
config :cennad, CennadWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4002],
  secret_key_base: "zlUGX70lbTC/lKUVTZk3H+qFXmHH6FukODznrAWE93lvBV1tGX9htfVfwlM72PGQ",
  server: false

# Print only warnings and errors during test
config :logger, level: :warning

# Initialize plugs at runtime for faster test compilation
config :phoenix, :plug_init_mode, :runtime

# Sort query params output of verified routes for robust url comparisons
config :phoenix,
  sort_verified_routes_query_params: true

config :cennad, Oban, testing: :manual
config :cennad, :start_runtime_on_boot, false
config :cennad, :allow_local_mail_endpoints, true
config :cennad, :sync_background_mutations, true
config :cennad, :prefer_on_device_backfill, false
config :cennad, :auto_sync_secondary_folders, false
config :bcrypt_elixir, log_rounds: 4
