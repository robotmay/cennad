defmodule Cennad.Privacy do
  @moduledoc """
  Tenant-scoped tracker telemetry statistics and deterministic sender/tracker
  blocking rule evaluation.
  """
  import Ecto.Query

  alias Cennad.Privacy.{BlockingRule, TrackerDetection}
  alias Cennad.Repo

  @spec list_blocking_rules(Ecto.UUID.t()) :: [BlockingRule.t()]
  def list_blocking_rules(user_id) do
    {:ok, rules} =
      Repo.with_tenant(user_id, fn ->
        BlockingRule
        |> order_by([r], desc: r.inserted_at)
        |> Repo.all(user_id: user_id)
      end)

    rules
  end

  @spec delete_blocking_rule(Ecto.UUID.t(), Ecto.UUID.t()) :: :ok | {:error, :not_found}
  def delete_blocking_rule(user_id, rule_id) do
    {:ok, res} =
      Repo.with_tenant(user_id, fn ->
        case Repo.get(BlockingRule, rule_id, user_id: user_id) do
          %BlockingRule{} = rule ->
            Repo.delete!(rule, user_id: user_id)
            :ok

          nil ->
            {:error, :not_found}
        end
      end)

    res
  end

  @doc """
  Evaluates deterministic `blocking_rules` against a message's sender address,
  sender domain, and detected trackers (`TrackerInspector`).
  Returns `{:matched, action, rule}` or `:no_match`.
  """
  @spec evaluate_rules(Ecto.UUID.t(), String.t(), String.t(), [map()]) ::
          {:matched, String.t(), BlockingRule.t()} | :no_match
  def evaluate_rules(user_id, from_address, from_domain, tracker_detections) do
    rules = list_blocking_rules(user_id)
    norm_addr = String.downcase(from_address || "")
    norm_dom = String.downcase(from_domain || "")

    detected_vendors =
      tracker_detections
      |> Enum.map(&String.downcase(&1[:vendor] || &1["vendor"] || ""))
      |> MapSet.new()

    detected_domains =
      tracker_detections
      |> Enum.map(&String.downcase(&1[:tracker_domain] || &1["tracker_domain"] || ""))
      |> MapSet.new()

    Enum.find_value(rules, :no_match, fn rule ->
      matched? =
        case rule.rule_type do
          "sender" ->
            norm_addr == rule.pattern

          "domain" ->
            norm_dom == rule.pattern or String.ends_with?(norm_dom, "." <> rule.pattern)

          "tracker_vendor" ->
            MapSet.member?(detected_vendors, rule.pattern)

          "tracker_domain" ->
            Enum.any?(
              detected_domains,
              &(&1 == rule.pattern or String.ends_with?(&1, "." <> rule.pattern))
            )

          _ ->
            false
        end

      if matched?, do: {:matched, rule.action, rule}, else: nil
    end)
  end

  @doc """
  Computes privacy & tracker statistics strictly scoped to `user_id` for the
  "Who's Tracking Me" dashboard.
  """
  @spec tracker_stats(Ecto.UUID.t()) :: map()
  def tracker_stats(user_id) do
    {:ok, stats} =
      Repo.with_tenant(user_id, fn ->
        total =
          from(td in TrackerDetection, select: count(td.id))
          |> Repo.one(user_id: user_id)

        by_kind =
          from(td in TrackerDetection,
            group_by: td.kind,
            select: {td.kind, count(td.id)}
          )
          |> Repo.all(user_id: user_id)
          |> Map.new()

        top_vendors =
          from(td in TrackerDetection,
            group_by: td.vendor,
            order_by: [desc: count(td.id), asc: td.vendor],
            limit: 10,
            select: %{vendor: td.vendor, count: count(td.id)}
          )
          |> Repo.all(user_id: user_id)

        top_senders =
          from(td in TrackerDetection,
            group_by: td.sender_domain,
            order_by: [desc: count(td.id), asc: td.sender_domain],
            limit: 10,
            select: %{sender_domain: td.sender_domain, count: count(td.id)}
          )
          |> Repo.all(user_id: user_id)

        %{
          total_blocked: total || 0,
          by_kind: by_kind,
          top_vendors: top_vendors,
          top_offending_senders: top_senders
        }
      end)

    stats
  end
end
