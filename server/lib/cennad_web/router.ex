defmodule CennadWeb.Router do
  use CennadWeb, :router

  pipeline :api do
    plug :accepts, ["json"]
    plug CennadWeb.Plugs.TrustedProxyIp
  end

  pipeline :auth_rate_limited do
    plug CennadWeb.Plugs.AuthRateLimiter
  end

  pipeline :authenticated do
    plug CennadWeb.Plugs.RequireAuth
  end

  pipeline :sensitive_rate_limited do
    plug CennadWeb.Plugs.AuthRateLimiter, scope: :sensitive_mutation
  end

  pipeline :public_share do
    plug :accepts, ["html"]
    plug CennadWeb.Plugs.TrustedProxyIp
    plug CennadWeb.Plugs.AuthRateLimiter, scope: :public_share, max_requests: 60
  end

  scope "/d", CennadWeb do
    pipe_through :public_share

    get "/:token", FileShareController, :show
    get "/:token/download", FileShareController, :download
  end

  scope "/api/v1", CennadWeb do
    pipe_through :api

    get "/health", ApiController, :health
  end

  scope "/api/v1", CennadWeb do
    pipe_through [:api, :auth_rate_limited]

    post "/auth/register", ApiController, :register
    post "/auth/login", ApiController, :login
  end

  scope "/api/v1", CennadWeb do
    pipe_through [:api, :authenticated, :sensitive_rate_limited]

    post "/auth/password", ApiController, :change_password
    post "/auth/delete_account", ApiController, :delete_user_account
    post "/accounts", ApiController, :create_account
    put "/accounts/:id", ApiController, :update_account
    post "/messages/send", ApiController, :send_message
    post "/file_shares/init", ApiController, :init_file_share
    post "/triage/playbook/distill", ApiController, :distill_playbook
    post "/preferences/test_llm", ApiController, :test_llm
  end

  scope "/api/v1", CennadWeb do
    pipe_through [:api, :authenticated]

    post "/auth/logout", ApiController, :logout
    get "/auth/sessions", ApiController, :list_sessions
    delete "/auth/sessions/:id", ApiController, :revoke_session
    post "/devices/push_token", ApiController, :register_push_token

    get "/bootstrap", ApiController, :bootstrap
    get "/sync", ApiController, :sync

    get "/accounts", ApiController, :list_accounts
    delete "/accounts/:id", ApiController, :delete_account
    post "/accounts/:id/backfill", ApiController, :backfill_account
    post "/accounts/:id/dismiss_backfill", ApiController, :dismiss_account_backfill
    post "/mailboxes/sync", ApiController, :sync_mailbox_folder
    post "/mailboxes/trash/empty", ApiController, :empty_trash

    get "/categories", ApiController, :list_categories
    post "/categories", ApiController, :create_category
    put "/categories/:id", ApiController, :update_category
    delete "/categories/:id", ApiController, :delete_category

    get "/messages/older", ApiController, :older_messages
    post "/messages/search", ApiController, :search_messages
    post "/messages/hydrate", ApiController, :hydrate_messages
    post "/messages/device_triage", ApiController, :apply_device_triage
    post "/messages/requeue_device_triage", ApiController, :requeue_device_triage
    post "/messages/move", ApiController, :move_messages
    post "/messages/bulk_flags", ApiController, :bulk_update_flags
    get "/messages/:id/attachments/:part_id", ApiController, :download_attachment
    get "/messages/:id/raw", ApiController, :download_raw
    post "/messages/:id/flags", ApiController, :update_flags
    post "/messages/:id/feedback", ApiController, :submit_feedback
    post "/messages/:id/reclassify_wrong_category", ApiController, :reclassify_wrong_category
    post "/messages/:id/translate", ApiController, :translate_message
    post "/messages/:id/unsubscribe", ApiController, :one_click_unsubscribe

    get "/drafts", ApiController, :list_drafts
    post "/drafts", ApiController, :upsert_draft
    delete "/drafts/:id", ApiController, :delete_draft

    get "/file_shares", ApiController, :list_file_shares
    post "/file_shares/:id/presign_parts", ApiController, :presign_file_share_parts
    post "/file_shares/:id/complete", ApiController, :complete_file_share
    post "/file_shares/:id/abort", ApiController, :abort_file_share
    delete "/file_shares/:id", ApiController, :delete_file_share
    get "/contacts", ApiController, :list_contacts
    post "/contacts/blind_sync", ApiController, :sync_blind_contacts

    get "/privacy/stats", ApiController, :privacy_stats
    get "/privacy/rules", ApiController, :list_rules
    post "/privacy/rules", ApiController, :create_rule
    delete "/privacy/rules/:id", ApiController, :delete_rule
    get "/proxy/image", ApiController, :proxy_image

    get "/triage/playbook", ApiController, :get_playbook
    put "/triage/playbook", ApiController, :update_playbook

    get "/preferences", ApiController, :get_preferences
    patch "/preferences", ApiController, :update_preferences
    put "/preferences", ApiController, :update_preferences
  end

  if Application.compile_env(:cennad, :dev_routes) do
    import Phoenix.LiveDashboard.Router

    pipeline :browser do
      plug :accepts, ["html"]
      plug :fetch_session
      plug :protect_from_forgery
      plug :put_secure_browser_headers
    end

    scope "/" do
      pipe_through :browser

      get "/", CennadWeb.DevRedirectController, :index

      live_dashboard "/dashboard",
        metrics: CennadWeb.Telemetry,
        additional_pages: [
          cennad_runtime: CennadWeb.RuntimeDashboardPage
        ]
    end
  end
end
