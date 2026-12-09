defmodule Cennad.Workers.ExpireSharedAttachmentsWorker do
  @moduledoc """
  Hourly Oban cron worker deleting expired shared attachment objects from S3
  and cleaning up abandoned multipart upload sessions.
  """
  use Oban.Worker, queue: :maintenance, max_attempts: 3

  @impl Oban.Worker
  def perform(%Oban.Job{}) do
    _ = Cennad.FileShares.cleanup_expired_and_stale()
    :ok
  end
end
