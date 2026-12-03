defmodule Cennad.Triage do
  @moduledoc """
  3-Layer Email Triage & Self-Learning Engine:

  1. **Deterministic Fast-Path (`0 ms`, `€0`):** User blocking rules (sender/domain/tracker)
     and `Sent`-derived Trusted Contact Graph (gated on non-suspicious provenance).
  2. **Instant Few-Shot Memory (`BGE M3` + AES-GCM encrypted vectors):** Retrieves the user's
     closest past `junk` and `keep` overrides via exact cosine similarity.
  3. **LLM Classification (`GLM 5.3 Flash` / `Kolibri 1`):** Uses the user's structured +
     custom categories and periodically distilled **Triage Playbook** (`GLM 5.3`).
  """
  import Ecto.Query

  alias Cennad.AI.Provider
  alias Cennad.{Mail, Privacy, Repo}
  alias Cennad.Triage.{TriageExample, TriagePlaybook}

  @distill_threshold 25

  @doc """
  Evaluates a parsed in-memory email (`mime`, `provenance`, `privacy_scan`) for `user_id`
  and returns `{:ok, verdict_map}` or `{:error, reason}`.
  """
  @spec evaluate_message(Ecto.UUID.t(), map(), map(), map(), map()) ::
          {:ok, map()} | {:error, term()}
  def evaluate_message(user_id, mime, provenance, privacy_scan, ai_overrides \\ %{}) do
    categories = Mail.list_categories(user_id)
    env = mime.envelope
    from_addr = env.from_address || ""
    from_domain = env.from_domain || ""

    # Layer 1A: Deterministic user blocking rules
    case Privacy.evaluate_rules(user_id, from_addr, from_domain, privacy_scan.detections) do
      {:matched, action, rule} when action in ["quarantine", "delete"] ->
        quarantine_cat = find_category(categories, "quarantine")

        {:ok,
         %{
           category_id: quarantine_cat && quarantine_cat.id,
           category_slug: "quarantine",
           move_to_junk: true,
           notify_policy: "none",
           priority: "low",
           spam_score: 1.0,
           ai_model: "rule:#{rule.rule_type}",
           reasoning: "Matched blocking rule #{rule.rule_type}=#{rule.pattern}"
         }}

      _ ->
        security_cat = find_category(categories, "security")

        # Layer 1B-Sec: High-confidence verified OTP / 2FA / login / security notifications
        # (instant 0 ms delivery for time-sensitive verification codes; never triggered on
        # suspicious provenance or disguised links so phishing is still caught)
        case security_cat &&
               detect_security_notification(
                 env,
                 mime.text_plain || env.preview || "",
                 provenance,
                 privacy_scan.disguised_links
               ) do
          {:matched, priority, reason} ->
            {:ok,
             %{
               category_id: security_cat.id,
               category_slug: "security",
               move_to_junk: false,
               notify_policy: security_cat.notify_policy || "push",
               priority: priority,
               spam_score: 0.0,
               ai_model: "security_detector",
               reasoning: reason
             }}

          _ ->
            in_trusted_graph? = from_addr != "" and Mail.trusted_contact?(user_id, from_addr)
            in_device_contacts? = from_addr != "" and Mail.device_contact?(user_id, from_addr)
            known_contact? = in_trusted_graph? or in_device_contacts?

            # Layer 1B: Trusted Contact Graph & Blind Apple Contacts Digests (strictly for human 1:1
            # correspondents — never for automated/noreply senders, ESP broadcasts, or List-Unsubscribe;
            # delegates messages with time-sensitive/urgent cues to Layer 3 so urgency + reason are captured!)
            if known_contact? and provenance.trust_level != "suspicious" and
                 not automated_or_transactional_message?(env, provenance) and
                 not potential_urgent_message?(env, mime) do
              personal_cat = find_category(categories, "personal")

              {:ok,
               %{
                 category_id: personal_cat && personal_cat.id,
                 category_slug: "personal",
                 move_to_junk: false,
                 notify_policy: (personal_cat && personal_cat.notify_policy) || "push",
                 priority: "normal",
                 spam_score: 0.0,
                 ai_model: if(in_device_contacts?, do: "device_contacts", else: "trusted_graph"),
                 reasoning:
                   if(in_device_contacts?,
                     do: "Sender matched your Contacts",
                     else: "Known correspondent in your Trusted Contact Graph"
                   )
               }}
            else
              # Layers 2 & 3: Few-shot vector lookup + LLM classification
              classify_with_ai(
                user_id,
                categories,
                mime,
                provenance,
                privacy_scan,
                ai_overrides,
                known_contact?
              )
            end
        end
    end
  end

  @doc """
  Evaluates a backfilled historical message that falls outside the user's `backfill_classify_days`
  window using strictly local `0 ms` deterministic checks (`€0`, zero external inference calls).
  """
  @spec evaluate_backfill_capped_message(Ecto.UUID.t(), map(), map(), map(), pos_integer()) ::
          {:ok, map()}
  def evaluate_backfill_capped_message(user_id, mime, provenance, privacy_scan, cap_days) do
    categories = Mail.list_categories(user_id)
    env = mime.envelope
    from_addr = env.from_address || ""
    from_domain = env.from_domain || ""

    case Privacy.evaluate_rules(user_id, from_addr, from_domain, privacy_scan.detections) do
      {:matched, action, rule} when action in ["quarantine", "delete"] ->
        quarantine_cat = find_category(categories, "quarantine")

        {:ok,
         %{
           category_id: quarantine_cat && quarantine_cat.id,
           category_slug: "quarantine",
           move_to_junk: true,
           notify_policy: "none",
           priority: "low",
           spam_score: 1.0,
           triage_status: "triaged",
           ai_model: "rule:#{rule.rule_type}",
           reasoning: "Matched blocking rule #{rule.rule_type}=#{rule.pattern}"
         }}

      _ ->
        security_cat = find_category(categories, "security")

        case security_cat &&
               detect_security_notification(
                 env,
                 mime.text_plain || env.preview || "",
                 provenance,
                 privacy_scan.disguised_links
               ) do
          {:matched, priority, reason} ->
            {:ok,
             %{
               category_id: security_cat.id,
               category_slug: "security",
               move_to_junk: false,
               notify_policy: "none",
               priority: priority,
               spam_score: 0.0,
               triage_status: "triaged",
               ai_model: "security_detector",
               reasoning: reason
             }}

          _ ->
            has_unsub? =
              get_in(provenance, [:unsubscribe, :has_list_unsubscribe]) == true or
                get_in(provenance, ["unsubscribe", "has_list_unsubscribe"]) == true or
                not is_nil(get_in(provenance, [:unsubscribe, :url])) or
                not is_nil(get_in(provenance, [:unsubscribe, :mailto]))

            target_slug =
              cond do
                from_addr != "" and provenance.trust_level != "suspicious" and
                  not automated_or_transactional_message?(env, provenance) and
                    (Mail.trusted_contact?(user_id, from_addr) or
                       Mail.device_contact?(user_id, from_addr)) ->
                  "personal"

                has_unsub? ->
                  "newsletters"

                automated_or_transactional_message?(env, provenance) ->
                  "transactional"

                true ->
                  "personal"
              end

            cat = find_category(categories, target_slug) || find_category(categories, "personal") || hd(categories)

            {:ok,
             %{
               category_id: cat.id,
               category_slug: cat.slug,
               move_to_junk: false,
               notify_policy: "none",
               priority: "normal",
               spam_score: 0.0,
               triage_status: "skipped_age_cap",
               ai_model: "backfill_cap",
               reasoning: "Skipped automatic classification (older than #{cap_days}-day backfill window)"
             }}
        end
    end
  end

  @doc """
  Records an explicit user Junk / Keep / Re-categorize decision, embeds a structural summary
  for immediate few-shot learning on the very next email, and triggers Playbook re-distillation
  every #{@distill_threshold} overrides (or when `:force_distill` is true).
  """
  @spec record_feedback(Ecto.UUID.t(), Cennad.Mail.Message.t(), String.t(), String.t(), keyword()) ::
          {:ok, Cennad.Mail.Message.t()} | {:error, term()}
  def record_feedback(user_id, message, verdict, target_category_slug, opts \\ [])
      when verdict in ["junk", "keep"] do
    ai_overrides = Keyword.get(opts, :ai_config, %{})
    force_distill? = Keyword.get(opts, :force_distill, false)
    clean_note = sanitize_user_note(Keyword.get(opts, :user_note))
    body_excerpt = sanitize_body_excerpt(Keyword.get(opts, :body_excerpt))
    priority_override = normalize_optional_priority(Keyword.get(opts, :priority))

    record_in_guide? =
      Keyword.get(opts, :record_in_guide, false) or clean_note != "" or
        not is_nil(priority_override)

    {provider, config} = Provider.resolve(ai_overrides)

    categories = Mail.list_categories(user_id)
    target_cat = find_category(categories, target_category_slug) || hd(categories)

    effective_priority =
      cond do
        not is_nil(priority_override) -> priority_override
        verdict == "junk" -> "low"
        true -> message.priority
      end

    summary = build_feedback_summary(message, effective_priority, body_excerpt, clean_note)

    case provider.embed_text(summary, config) do
      {:ok, vector} ->
        _ =
          Mail.record_triage_example(user_id, %{
            verdict: verdict,
            category_slug: target_cat.slug,
            encrypted_summary: summary,
            encrypted_embedding: vector
          })

      {:error, _} ->
        :ok
    end

    from_addr = message.encrypted_envelope["from_address"]

    cond do
      verdict == "keep" and target_cat.slug == "personal" and
        is_binary(from_addr) and from_addr != "" and not automated_sender_address?(from_addr) ->
        Mail.trust_contact(user_id, from_addr, "manual")

      is_binary(from_addr) and from_addr != "" and
          (verdict == "junk" or target_cat.slug != "personal") ->
        Mail.untrust_contact(user_id, from_addr)

      true ->
        :ok
    end

    correction_reasoning =
      if clean_note != "" do
        "Sorted into #{target_cat.name} (#{effective_priority}): #{clean_note}"
      else
        "Sorted into #{target_cat.name} (#{effective_priority})"
      end

    {:ok, updated_msg} =
      Mail.upsert_message_metadata(user_id, %{
        account_id: message.account_id,
        mailbox: message.mailbox,
        uid: message.uid,
        uid_validity: message.uid_validity,
        category_id: target_cat.id,
        flags: message.flags,
        encrypted_envelope: message.encrypted_envelope,
        priority: effective_priority,
        spam_score: if(verdict == "junk", do: 1.0, else: 0.0),
        triage_status: "manual",
        ai_model: "manual",
        ai_reasoning_encrypted: correction_reasoning,
        provenance: message.provenance,
        tracker_count: message.tracker_count
      })

    if record_in_guide? do
      append_contextual_rule_to_playbook(
        user_id,
        target_cat,
        effective_priority,
        message,
        body_excerpt,
        clean_note
      )
    end

    maybe_bump_or_distill_playbook(user_id, provider, config, force_distill?)

    {:ok, updated_msg}
  end

  @doc """
  Distills (or updates) a new version of the user's plain-English Triage Playbook from
  stored `triage_examples` and `trusted_contacts`.
  """
  @spec distill_user_playbook(Ecto.UUID.t(), map()) ::
          {:ok, TriagePlaybook.t()} | {:error, term()}
  def distill_user_playbook(user_id, ai_overrides \\ %{}) do
    {provider, config} = Provider.resolve(ai_overrides)
    previous = Mail.latest_playbook(user_id)

    examples =
      from(te in TriageExample, order_by: [desc: te.inserted_at], limit: 60)
      |> Repo.all(user_id: user_id)

    cats_by_id = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1.name})

    observed_summaries =
      from(m in Cennad.Mail.Message, order_by: [desc: m.internal_date], limit: 40)
      |> Repo.all(user_id: user_id)
      |> Enum.map(fn m ->
        env = m.encrypted_envelope || %{}
        cat_name = Map.get(cats_by_id, m.category_id, "Inbox")

        "category=#{cat_name} priority=#{m.priority} from=#{env["from_address"]} subject=#{env["subject"]}"
      end)

    if examples == [] and observed_summaries == [] do
      {:error, :insufficient_history}
    else
      junk_summaries =
        examples |> Enum.filter(&(&1.verdict == "junk")) |> Enum.map(& &1.encrypted_summary)

      keep_summaries =
        examples |> Enum.filter(&(&1.verdict == "keep")) |> Enum.map(& &1.encrypted_summary)

      preserved_manual =
        if previous && previous.distilled_by_model in ["manual_rule", "user_edited"] do
          previous.encrypted_markdown
        else
          nil
        end

      bundle = %{
        previous_markdown: preserved_manual,
        junk_summaries: junk_summaries,
        keep_summaries: keep_summaries,
        observed_summaries: observed_summaries
      }

      with {:ok, %{markdown: markdown, model_used: model}} <-
             provider.distill_playbook(bundle, config) do
        next_ver = if previous, do: previous.version + 1, else: 1

        %TriagePlaybook{}
        |> TriagePlaybook.changeset(%{
          user_id: user_id,
          version: next_ver,
          encrypted_markdown: markdown,
          overrides_since_distill: 0,
          distilled_by_model: model
        })
        |> Repo.insert(user_id: user_id)
      end
    end
  end

  @doc """
  Saves a user's manual plain-English edits to their Triage Playbook directly from the client UI.
  """
  @spec save_manual_playbook(Ecto.UUID.t(), String.t()) ::
          {:ok, TriagePlaybook.t()} | {:error, Ecto.Changeset.t()}
  def save_manual_playbook(user_id, markdown) when is_binary(markdown) do
    previous = Mail.latest_playbook(user_id)
    next_ver = if previous, do: previous.version + 1, else: 1

    %TriagePlaybook{}
    |> TriagePlaybook.changeset(%{
      user_id: user_id,
      version: next_ver,
      encrypted_markdown: markdown,
      overrides_since_distill: 0,
      distilled_by_model: "user_edited"
    })
    |> Repo.insert(user_id: user_id)
  end

  @doc """
  Bootstraps a user's triage intelligence from parsed envelopes sampled from `Sent`, `Junk`,
  and `INBOX`:
  1. Populates `trusted_contacts` from `Sent` recipients (`To` / `Cc`).
  2. Seeds initial `junk` and `keep` vector examples and distills Playbook v1.
  3. Identifies unreplied first-time `INBOX` senders for the 60-second onboarding calibration view.
  """
  @spec bootstrap_from_samples(Ecto.UUID.t(), map(), map()) :: {:ok, map()}
  def bootstrap_from_samples(user_id, samples, ai_overrides \\ %{}) do
    {provider, config} = Provider.resolve(ai_overrides)

    sent_envelopes = Map.get(samples, :sent, [])
    junk_envelopes = Map.get(samples, :junk, [])
    inbox_envelopes = Map.get(samples, :inbox, [])

    trusted_count =
      sent_envelopes
      |> Enum.flat_map(fn env -> (env[:to] || []) ++ (env[:cc] || []) end)
      |> Enum.map(& &1.address)
      |> Enum.reject(&(&1 == "" or automated_sender_address?(&1)))
      |> Enum.uniq()
      |> Enum.reduce(0, fn addr, acc ->
        case Mail.trust_contact(user_id, addr, "sent") do
          {:ok, _} -> acc + 1
          _ -> acc
        end
      end)

    for env <- Enum.take(junk_envelopes, 25) do
      summary = envelope_sample_summary(env, "junk_folder")

      case provider.embed_text(summary, config) do
        {:ok, vec} ->
          Mail.record_triage_example(user_id, %{
            verdict: "junk",
            category_slug: "quarantine",
            encrypted_summary: summary,
            encrypted_embedding: vec
          })

        _ ->
          :ok
      end
    end

    for env <- Enum.take(sent_envelopes, 15) do
      summary = envelope_sample_summary(env, "sent_thread")

      case provider.embed_text(summary, config) do
        {:ok, vec} ->
          Mail.record_triage_example(user_id, %{
            verdict: "keep",
            category_slug: "personal",
            encrypted_summary: summary,
            encrypted_embedding: vec
          })

        _ ->
          :ok
      end
    end

    playbook_result =
      if junk_envelopes != [] or sent_envelopes != [] do
        distill_user_playbook(user_id, ai_overrides)
      else
        {:ok, nil}
      end

    calibration_candidates =
      inbox_envelopes
      |> Enum.filter(fn env ->
        addr = env[:from_address] || ""
        addr != "" and is_nil(env[:in_reply_to]) and not Mail.trusted_contact?(user_id, addr)
      end)
      |> Enum.uniq_by(& &1[:from_address])
      |> Enum.take(20)

    {:ok,
     %{
       trusted_contacts_seeded: trusted_count,
       playbook_created?: match?({:ok, %TriagePlaybook{}}, playbook_result),
       calibration_candidates: calibration_candidates
     }}
  end

  # Internal AI pipeline

  defp classify_with_ai(
         user_id,
         categories,
         mime,
         provenance,
         privacy_scan,
         ai_overrides,
         known_contact?
       ) do
    {provider, config} = Provider.resolve(ai_overrides)
    env = mime.envelope
    body_excerpt = mime.text_plain || env.preview || ""

    tracker_vendors =
      privacy_scan.detections
      |> Enum.map(& &1.vendor)
      |> Enum.uniq()

    signals = %{
      from_domain: env.from_domain,
      sender_in_user_contacts: known_contact?,
      return_path_aligned: provenance.return_path_aligned,
      reply_to_mismatch: provenance.reply_to_mismatch,
      trust_level: provenance.trust_level,
      spf: provenance.auth.spf,
      dkim: provenance.auth.dkim,
      dkim_aligned: provenance.auth.dkim_aligned,
      dmarc: provenance.auth.dmarc,
      sending_esp: provenance.sending_esp,
      cold_outreach_signals: provenance.cold_outreach_signals,
      tracker_vendors: tracker_vendors,
      blocked_beacons: privacy_scan.blocked_beacon_count,
      disguised_links_count: length(privacy_scan.disguised_links)
    }

    embed_query_text =
      "domain=#{env.from_domain} esp=#{provenance.sending_esp || "none"} trackers=#{Enum.join(tracker_vendors, ",")} subject=#{env.subject} #{String.slice(body_excerpt, 0, 600)}"

    similar_examples =
      case provider.embed_text(embed_query_text, config) do
        {:ok, vec} -> Mail.similar_triage_examples(user_id, vec, limit: 5)
        {:error, _} -> []
      end

    playbook = Mail.latest_playbook(user_id)

    bundle = %{
      categories: categories,
      playbook_markdown: playbook && playbook.encrypted_markdown,
      signals: signals,
      similar_examples: similar_examples,
      from_display: format_from_display(env),
      subject: env.subject,
      body_excerpt: body_excerpt
    }

    with {:ok, ai_res} <- provider.classify_email(bundle, config) do
      effective_slug =
        if known_contact? and provenance.trust_level != "suspicious" and
             ai_res.category_slug == "quarantine" do
          "personal"
        else
          ai_res.category_slug
        end

      matched_cat =
        find_category(categories, effective_slug) ||
          if(ai_res.spam_score >= 0.75 and not known_contact?,
            do: find_category(categories, "quarantine"),
            else: find_category(categories, "personal")
          ) || hd(categories)

      {:ok,
       %{
         category_id: matched_cat.id,
         category_slug: matched_cat.slug,
         move_to_junk: matched_cat.move_to_junk,
         notify_policy: matched_cat.notify_policy,
         priority: ai_res.priority,
         spam_score: ai_res.spam_score,
         ai_model: ai_res.model_used,
         reasoning: ai_res.reasoning
       }}
    end
  end

  defp maybe_bump_or_distill_playbook(user_id, _provider, _config, true) do
    _ = distill_user_playbook(user_id)
    :ok
  end

  defp maybe_bump_or_distill_playbook(user_id, _provider, _config, false) do
    case Mail.latest_playbook(user_id) do
      %TriagePlaybook{} = pb ->
        new_count = pb.overrides_since_distill + 1

        if new_count >= @distill_threshold do
          _ = distill_user_playbook(user_id)
        else
          pb
          |> TriagePlaybook.changeset(%{overrides_since_distill: new_count})
          |> Repo.update(user_id: user_id)
        end

      nil ->
        :ok
    end
  end

  defp find_category(categories, slug) do
    Enum.find(categories, &(&1.slug == slug))
  end

  defp format_from_display(%{from_name: name, from_address: addr})
       when is_binary(name) and name != "" do
    "#{name} <#{addr}>"
  end

  defp format_from_display(%{from_address: addr}), do: addr || ""

  defp build_feedback_summary(message, priority, body_excerpt, clean_note) do
    env = message.encrypted_envelope || %{}
    prov = message.provenance || %{}

    snippet =
      if body_excerpt != "", do: body_excerpt, else: String.slice(env["preview"] || "", 0, 240)

    base =
      "priority=#{priority} domain=#{prov["from_domain"] || env["from_domain"]} sender=#{env["from_address"]} esp=#{prov["sending_esp"] || "none"} signals=#{Enum.join(prov["cold_outreach_signals"] || [], ",")} subject=#{env["subject"]} body_excerpt=#{snippet}"

    if clean_note != "" do
      base <> " | user_note=" <> clean_note
    else
      base
    end
  end

  defp append_contextual_rule_to_playbook(
         user_id,
         target_cat,
         priority,
         message,
         body_excerpt,
         clean_note
       ) do
    env = message.encrypted_envelope || %{}
    sender = env["from_address"] || env["from_domain"] || "sender"
    domain = env["from_domain"] || message.provenance["from_domain"] || sender
    subject = (env["subject"] || "(No Subject)") |> String.replace(~r/\s+/, " ") |> String.trim()

    snippet =
      if(body_excerpt != "", do: body_excerpt, else: env["preview"] || "")
      |> String.replace(~r/\s+/, " ")
      |> String.trim()
      |> String.slice(0, 220)

    snippet_clause = if snippet != "", do: " · Content: \"#{snippet}\"", else: ""
    note_clause = if clean_note != "", do: " — Note: #{clean_note}", else: ""

    bullet =
      "- **#{target_cat.name}** (`#{priority}` priority) — Example from `#{sender}` · Subject: \"#{subject}\"#{snippet_clause} *(apply to emails matching this subject/topic, not all mail from `@#{domain}`)*#{note_clause}"

    previous = Mail.latest_playbook(user_id)
    next_ver = if previous, do: previous.version + 1, else: 1

    updated_md =
      case previous && String.trim(previous.encrypted_markdown || "") do
        existing when is_binary(existing) and existing != "" ->
          if String.contains?(existing, bullet) do
            existing
          else
            existing <> "\n" <> bullet
          end

        _ ->
          "## Inbox Sorting Guide\n" <> bullet
      end

    _ =
      %TriagePlaybook{}
      |> TriagePlaybook.changeset(%{
        user_id: user_id,
        version: next_ver,
        encrypted_markdown: updated_md,
        overrides_since_distill: (previous && previous.overrides_since_distill) || 0,
        distilled_by_model: "manual_rule"
      })
      |> Repo.insert(user_id: user_id)

    :ok
  end

  defp sanitize_body_excerpt(excerpt) when is_binary(excerpt) do
    excerpt
    |> String.replace(~r/\s+/, " ")
    |> String.trim()
    |> String.slice(0, 320)
  end

  defp sanitize_body_excerpt(_), do: ""

  defp sanitize_user_note(note) when is_binary(note) do
    note
    |> String.replace(~r/\s+/, " ")
    |> String.trim()
    |> String.slice(0, 1_000)
  end

  defp sanitize_user_note(_), do: ""

  defp normalize_optional_priority(p) when p in ["urgent", "normal", "low"], do: p
  defp normalize_optional_priority(_), do: nil

  defp envelope_sample_summary(env, tag) do
    "source=#{tag} domain=#{env[:from_domain]} subject=#{env[:subject]} preview=#{String.slice(env[:preview] || "", 0, 200)}"
  end

  @automated_local_parts ~w(
    noreply no-reply no_reply donotreply do-not-reply do_not_reply
    invoicing invoices invoice receipts receipt billing payments payment
    payouts payout orders order shipping tracking notifications notification
    notify alerts alert automated auto mailer-daemon postmaster bounce bounces
    newsletter newsletters digest updates system
    security auth verify verification otp 2fa login signin
  )

  @automated_subdomain_prefixes ~w(
    messaging. mail. email. notify. notifications. alerts. transactional.
    bounce. bounces. em. e. mg. post.
  )

  @doc """
  Returns true when `address` looks like an automated / bulk / role notification sender
  (e.g., `noreply@`, `invoicing@messaging.squareup.com`) rather than a human 1:1 correspondent.
  """
  @spec automated_sender_address?(String.t() | nil) :: boolean()
  def automated_sender_address?(address) when is_binary(address) do
    normalized = address |> String.trim() |> String.downcase()

    case String.split(normalized, "@", parts: 2) do
      [local, domain] when local != "" and domain != "" ->
        base_local = local |> String.split("+", parts: 2) |> hd()

        base_local in @automated_local_parts or
          String.contains?(base_local, ["noreply", "no-reply", "donotreply", "mailer-daemon"]) or
          Enum.any?(@automated_subdomain_prefixes, &String.starts_with?(domain, &1))

      _ ->
        false
    end
  end

  def automated_sender_address?(_), do: false

  defp automated_or_transactional_message?(env, provenance) do
    from_addr = Map.get(env, :from_address) || Map.get(env, "from_address") || ""
    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")
    sending_esp = Map.get(provenance, :sending_esp) || Map.get(provenance, "sending_esp")

    has_list_unsub? =
      get_in(provenance, [:unsubscribe, :has_list_unsubscribe]) == true or
        get_in(provenance, ["unsubscribe", "has_list_unsubscribe"]) == true

    automated_sender_address?(from_addr) or
      not is_nil(sending_esp) or
      has_list_unsub? or
      Regex.match?(
        ~r/\b(receipt|invoice|order\s*#|order\s+confirmation|payment|payout|refund|dispatched|shipped|statement|transfer\s+sent|verification\s+code|one[- ]time|passcode|2fa|otp|sign[- ]in|login|password\s+reset|security\s+alert)\b/i,
        subject
      )
  end

  @doc """
  Detects verified one-time passcodes (OTP / 2FA), magic sign-in links, login notifications,
  password resets, and account security alerts. Returns `{:matched, priority, reason}` or `:none`.
  """
  @spec detect_security_notification(map(), String.t(), map(), list()) ::
          {:matched, String.t(), String.t()} | :none
  def detect_security_notification(env, body_text, provenance, disguised_links \\ []) do
    trust_level = Map.get(provenance, :trust_level) || Map.get(provenance, "trust_level")

    if trust_level != "verified" or (is_list(disguised_links) and disguised_links != []) do
      :none
    else
      subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")
      snippet = String.slice(to_string(body_text || Map.get(env, :preview) || Map.get(env, "preview") || ""), 0, 500)
      combined = subject <> " " <> snippet

      cond do
        Regex.match?(
          ~r/\b(otp|2fa|mfa|one[- ]time\s+(passcode|password|code)|verification\s+code|security\s+code|login\s+code|sign[- ]in\s+code|authentication\s+code|magic\s+link|sign[- ]in\s+link)\b/i,
          combined
        ) or
            (Regex.match?(~r/\b\d{6,8}\b/, subject) and
               Regex.match?(~r/\b(code|passcode|verify|sign[- ]in|login)\b/i, subject)) ->
          {:matched, "urgent", "One-time verification or sign-in code requiring prompt use"}

        Regex.match?(
          ~r/\b(reset\s+your\s+password|password\s+reset|suspicious\s+(sign[- ]in|login|activity)|unusual\s+(sign[- ]in|login|activity)|unauthorized\s+(sign[- ]in|login|access)|sign[- ]in\s+blocked|account\s+locked)\b/i,
          subject
        ) ->
          {:matched, "urgent", "Time-sensitive password reset or account security warning"}

        Regex.match?(
          ~r/\b(new\s+(sign[- ]in|login|device|browser\s+login)|sign[- ]in\s+(attempt|alert|notification|detected|from\s+a\s+new)|login\s+(attempt|alert|notification|detected|from\s+a\s+new)|was\s+signed\s+in\s+to|signed\s+in\s+from\s+a\s+new|password\s+(changed|updated|was\s+changed)|two[- ]factor\s+authentication|passkey\s+(added|removed)|ssh\s+key\s+(added|removed)|api\s+(key|token)\s+(created|revoked)|security\s+(alert|warning|notice|notification))\b/i,
          subject
        ) ->
          {:matched, "normal", "Account sign-in or security notification"}

        true ->
          :none
      end
    end
  end

  defp potential_urgent_message?(env, mime) do
    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")
    preview = to_string(mime[:text_plain] || Map.get(env, :preview) || "")
    combined = subject <> " " <> String.slice(preview, 0, 500)

    Regex.match?(
      ~r/\b(urgent|asap|immediately|emergency|action\s+required|time[- ]sensitive|overdue|declined|failed|locked|suspended|security\s+alert|verification\s+code|2fa|otp|deadline|today)\b/i,
      combined
    )
  end
end
