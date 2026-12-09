# This file is responsible for configuring your application
# and its dependencies with the aid of the Config module.
#
# This configuration file is loaded before any dependency and
# is restricted to this project.

# General application configuration
import Config

config :cennad,
  ecto_repos: [Cennad.Repo],
  generators: [timestamp_type: :utc_datetime, binary_id: true]

config :cennad, Oban,
  engine: Oban.Engines.Basic,
  queues: [triage_retry: 10, maintenance: 5, backfill: 2],
  plugins: [
    {Oban.Plugins.Cron, crontab: [{"0 * * * *", Cennad.Workers.ExpireSharedAttachmentsWorker}]}
  ],
  repo: Cennad.Repo

config :cennad, :file_sharing,
  threshold_bytes: 15_728_640,
  max_file_bytes: 2_147_483_648,
  part_size_bytes: 16_777_216,
  default_ttl_days: 30

config :cennad, :ai,
  provider_name: "openai_compatible",
  base_url: "https://api.openai.com/v1",
  chat_model: "gpt-4o-mini",
  distill_model: "gpt-4o-mini",
  embedding_model: "text-embedding-3-small"

# Configure the endpoint
config :cennad, CennadWeb.Endpoint,
  url: [host: "localhost"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [json: CennadWeb.ErrorJSON],
    layout: false
  ],
  pubsub_server: Cennad.PubSub,
  live_view: [signing_salt: "P5D48GxY"]

# Configure Elixir's Logger
config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id]

# Use Jason for JSON parsing in Phoenix
config :phoenix, :json_library, Jason

# Import environment specific config. This must remain at the bottom
# of this file so it overrides the configuration defined above.
import_config "#{config_env()}.exs"
