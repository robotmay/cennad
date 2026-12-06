defmodule Cennad.Triage do
  @moduledoc """
  3-Layer Security-Hardened Email Triage & Self-Learning Engine:

  1. **Deterministic Fast-Path (`0 ms`):** User blocking rules (sender/domain/tracker),
     verified OTP/login security detector, and `Sent`/Contacts-derived Trusted Contact Graph
     (gated on non-suspicious provenance and zero prompt-manipulation signals).
  2. **Instant Few-Shot Memory (optional embeddings + AES-GCM encrypted vectors):** Retrieves
     the user's closest past `junk` and `keep` overrides via exact cosine similarity when an
     embedding model is configured.
  3. **LLM Classification (OpenAI-compatible or Anthropic, server-default or user BYOK):**
     Uses randomized-nonce JSON data boundaries, adversarial prompt-manipulation detection,
     post-LLM deterministic security clamps, and the user's distilled **Triage Playbook**.
  """
  import Ecto.Query

  alias Cennad.AI.{Prompts, Provider}
  alias Cennad.{Mail, MIME, Privacy, Repo}
  alias Cennad.Triage.{TriageExample, TriagePlaybook}

  @distill_threshold 25

  @doc """
  Evaluates a parsed in-memory email (`mime`, `provenance`, `privacy_scan`) for `user_id`
  and returns `{:ok, verdict_map}` or `{:error, reason}`.
  """
  @spec evaluate_message(Ecto.UUID.t(), map(), map(), map(), map(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def evaluate_message(
        user_id,
        mime,
        provenance,
        privacy_scan,
        ai_overrides \\ %{},
        opts \\ []
      ) do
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
        manipulation_signals = detect_prompt_manipulation_signals(mime, provenance)
        security_cat = find_category(categories, "security")

        # Layer 1B-Sec: High-confidence verified OTP / 2FA / login / security notifications
        # (instant 0 ms delivery for time-sensitive verification codes; never triggered on
        # suspicious provenance, disguised links, bulk marketing headers, or prompt manipulation)
        case security_cat &&
               detect_security_notification(
                 env,
                 mime.text_plain || env.preview || "",
                 provenance,
                 privacy_scan.disguised_links,
                 manipulation_signals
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
            # correspondents — never for automated/noreply senders, ESP broadcasts, List-Unsubscribe,
            # or messages containing prompt-manipulation signals)
            if known_contact? and provenance.trust_level != "suspicious" and
                 manipulation_signals == [] and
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
              # Layers 2 & 3: Few-shot vector lookup + LLM classification + post-LLM clamps
              classify_with_ai(
                user_id,
                categories,
                mime,
                provenance,
                privacy_scan,
                ai_overrides,
                known_contact?,
                manipulation_signals,
                Keyword.get(opts, :account_context),
                internal_date: Keyword.get(opts, :internal_date)
              )
            end
        end
    end
  end

  @doc """
  Reclassifies an existing message after the user clicks "Wrong Category", excluding the
  previously rejected category/categories and passing the rejected assessment to the LLM.
  """
  @spec reclassify_wrong_category(Ecto.UUID.t(), Cennad.Mail.Message.t(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def reclassify_wrong_category(user_id, %Cennad.Mail.Message{} = msg, opts \\ []) do
    categories = Mail.list_categories(user_id)
    current_cat = Enum.find(categories, &(&1.id == msg.category_id))
    current_slug = (current_cat && current_cat.slug) || "personal"

    raw_excluded =
      opts
      |> Keyword.get(:excluded_category_slugs, [])
      |> Enum.map(&normalize_slug/1)

    initial_excluded = MapSet.new([current_slug | raw_excluded])
    initial_candidates = Enum.reject(categories, &MapSet.member?(initial_excluded, &1.slug))

    {excluded_set, candidate_categories} =
      if initial_candidates != [] do
        {initial_excluded, initial_candidates}
      else
        reset_set = MapSet.new([current_slug])
        reset_candidates = Enum.reject(categories, &MapSet.member?(reset_set, &1.slug))

        if reset_candidates != [],
          do: {reset_set, reset_candidates},
          else: {MapSet.new(), categories}
      end

    rejected_labels =
      categories
      |> Enum.filter(&MapSet.member?(excluded_set, &1.slug))
      |> Enum.map(fn c -> "#{c.name} (`#{to_llm_slug(c.slug)}`)" end)

    prev_label =
      if current_cat,
        do: "#{current_cat.name} (`#{to_llm_slug(current_cat.slug)}`)",
        else: current_slug

    previous_assessment = %{
      previous_category_label: prev_label,
      rejected_labels: rejected_labels,
      previous_reasoning: msg.ai_reasoning_encrypted || ""
    }

    env_map = msg.encrypted_envelope || %{}
    prov_map = msg.provenance || %{}
    body_excerpt = Keyword.get(opts, :body_excerpt) || env_map["preview"] || ""

    env = %{
      subject: env_map["subject"] || "",
      from_name: env_map["from_name"],
      from_address: env_map["from_address"] || "",
      from_domain: env_map["from_domain"] || "",
      preview: env_map["preview"] || "",
      return_path: env_map["return_path"],
      reply_to: env_map["reply_to"] || [],
      in_reply_to: env_map["in_reply_to"],
      references: env_map["references"] || []
    }

    mime = %{
      envelope: env,
      text_plain: body_excerpt,
      html_visible_text: body_excerpt,
      raw_text_plain: body_excerpt,
      hidden_text: ""
    }

    auth_map = prov_map["auth"] || %{}

    provenance = %{
      trust_level: prov_map["trust_level"] || "neutral",
      return_path_aligned: Map.get(prov_map, "return_path_aligned", true),
      reply_to_mismatch: prov_map["reply_to_mismatch"] == true,
      auth: %{
        spf: auth_map["spf"] || "none",
        dkim: auth_map["dkim"] || "none",
        dkim_aligned: auth_map["dkim_aligned"] == true,
        dmarc: auth_map["dmarc"] || "none"
      },
      sending_esp: prov_map["sending_esp"],
      is_bulk_or_automated: prov_map["is_bulk_or_automated"] == true,
      cold_outreach_signals: prov_map["cold_outreach_signals"] || [],
      warnings: prov_map["warnings"] || [],
      disguised_links: prov_map["disguised_links"] || [],
      unsubscribe: msg.unsubscribe_info || %{}
    }

    privacy_scan = %{
      detections: [],
      disguised_links: prov_map["disguised_links"] || [],
      blocked_beacon_count: 0
    }

    from_addr = env.from_address
    known_contact? =
      from_addr != "" and
        (Mail.trusted_contact?(user_id, from_addr) or Mail.device_contact?(user_id, from_addr))

    manipulation_signals =
      case List.wrap(prov_map["prompt_manipulation_signals"] || []) do
        [] -> detect_prompt_manipulation_signals(mime, provenance)
        existing -> existing
      end

    ai_overrides = Keyword.get(opts, :ai_config, %{})
    {_provider, config} = Provider.resolve_for_user(user_id, ai_overrides)

    cond do
      Map.get(config, :disabled, false) or Map.get(config, :on_device, false) ->
        cat =
          resolve_local_heuristic_category(
            user_id,
            candidate_categories,
            env,
            provenance,
            privacy_scan,
            manipulation_signals
          )

        current_name = (current_cat && current_cat.name) || current_slug

        {:ok,
         %{
           category_id: cat.id,
           category_slug: cat.slug,
           move_to_junk: cat.move_to_junk,
           notify_policy: cat.notify_policy,
           priority: msg.priority || "normal",
           spam_score: if(cat.slug == "quarantine", do: 0.9, else: 0.05),
           ai_model: "local_heuristics",
           reasoning:
             Prompts.sanitize_reasoning(
               "Reclassified into #{cat.name} after #{current_name} was marked incorrect"
             )
         }}

      true ->
        classify_with_ai(
          user_id,
          categories,
          mime,
          provenance,
          privacy_scan,
          ai_overrides,
          known_contact?,
          manipulation_signals,
          Keyword.get(opts, :account_context),
          candidate_categories: candidate_categories,
          previous_assessment: previous_assessment,
          internal_date: msg.internal_date
        )
    end
  end

  @doc """
  Evaluates a backfilled historical message that falls outside the user's `backfill_classify_days`
  window using strictly local `0 ms` deterministic checks (`€0`, zero external inference calls).
  """
  @spec evaluate_backfill_capped_message(Ecto.UUID.t(), map(), map(), map(), pos_integer()) ::
          {:ok, map()}
  def evaluate_backfill_capped_message(
        user_id,
        mime,
        provenance,
        privacy_scan,
        cap_days,
        opts \\ []
      ) do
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
        manipulation_signals = detect_prompt_manipulation_signals(mime, provenance)
        security_cat = find_category(categories, "security")

        case security_cat &&
               detect_security_notification(
                 env,
                 mime.text_plain || env.preview || "",
                 provenance,
                 privacy_scan.disguised_links,
                 manipulation_signals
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
            {_provider, ai_cfg} = Provider.resolve_for_user(user_id)
            prefer_on_device? = Keyword.get(opts, :prefer_on_device, false)
            on_device? =
              Map.get(ai_cfg, :on_device, false) or
                (prefer_on_device? and not Map.get(ai_cfg, :disabled, false))

            cat =
              resolve_local_heuristic_category(
                user_id,
                categories,
                env,
                provenance,
                privacy_scan,
                manipulation_signals
              )

            if on_device? do
              {:ok,
               %{
                 category_id: cat.id,
                 category_slug: cat.slug,
                 move_to_junk: false,
                 notify_policy: "none",
                 priority: "normal",
                 spam_score: if(cat.slug == "quarantine", do: 0.9, else: 0.0),
                 triage_status: "awaiting_device_ai",
                 ai_model: "pending_on_device",
                 reasoning:
                   "Backfilled message awaiting on-device Apple Intelligence classification (local rules applied)"
               }}
            else
              {:ok,
               %{
                 category_id: cat.id,
                 category_slug: cat.slug,
                 move_to_junk: false,
                 notify_policy: "none",
                 priority: "normal",
                 spam_score: if(cat.slug == "quarantine", do: 0.9, else: 0.0),
                 triage_status: "skipped_age_cap",
                 ai_model: "backfill_cap",
                 reasoning:
                   "Skipped automatic classification (older than #{cap_days}-day backfill window)"
               }}
            end
        end
    end
  end

  @doc """
  Records an explicit user Junk / Keep / Re-categorize decision, embeds a structural summary
  for immediate few-shot learning when embeddings are configured, and triggers Playbook
  re-distillation every #{@distill_threshold} overrides (or when `:force_distill` is true).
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

    {provider, config} = Provider.resolve_for_user(user_id, ai_overrides)

    categories = Mail.list_categories(user_id)
    target_cat = find_category(categories, target_category_slug) || hd(categories)

    effective_priority =
      cond do
        not is_nil(priority_override) -> priority_override
        verdict == "junk" -> "low"
        true -> message.priority
      end

    summary = build_feedback_summary(message, effective_priority, clean_note)

    if not Map.get(config, :disabled, false) do
      embed_input =
        if body_excerpt != "", do: "#{summary} excerpt=#{body_excerpt}", else: summary

      run_mutation_async_or_sync(user_id, fn ->
        case provider.embed_text(embed_input, config) do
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
      end)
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
      Mail.update_message_by_id(user_id, message.id, %{
        category_id: target_cat.id,
        priority: effective_priority,
        spam_score: if(verdict == "junk", do: 1.0, else: 0.0),
        triage_status: "manual",
        ai_model: "manual",
        ai_reasoning_encrypted: correction_reasoning,
        provenance: message.provenance,
        tracker_count: message.tracker_count
      })

    target_mailbox = Keyword.get(opts, :mailbox, updated_msg.mailbox)

    {:ok, updated_msg} =
      if is_binary(target_mailbox) and target_mailbox != "" and
           target_mailbox != updated_msg.mailbox do
        Mail.move_message_mailbox(user_id, updated_msg, target_mailbox)
      else
        {:ok, updated_msg}
      end

    if record_in_guide? do
      append_contextual_rule_to_playbook(
        user_id,
        target_cat,
        effective_priority,
        message,
        clean_note
      )
    end

    maybe_bump_or_distill_playbook(user_id, ai_overrides, force_distill?)

    {:ok, updated_msg}
  end

  @doc """
  Distills (or updates) a new version of the user's plain-English Triage Playbook from
  stored `triage_examples` and sanitized non-quarantined message observations.
  """
  @spec distill_user_playbook(Ecto.UUID.t(), map()) ::
          {:ok, TriagePlaybook.t()} | {:error, term()}
  def distill_user_playbook(user_id, ai_overrides \\ %{}) do
    {provider, config} = Provider.resolve_for_user(user_id, ai_overrides)

    if Map.get(config, :disabled, false) do
      {:error, :llm_disabled}
    else
      previous = Mail.latest_playbook(user_id)

      examples =
        Repo.with_tenant(user_id, fn ->
          from(te in TriageExample, order_by: [desc: te.inserted_at], limit: 60)
          |> Repo.all(user_id: user_id)
        end)
        |> elem(1)

      cats = Mail.list_categories(user_id)
      cats_by_id = Map.new(cats, &{&1.id, &1})

      # Indirect prompt-injection defense: exclude quarantined/suspicious spam and any subject
      # containing classifier-instruction patterns from observed_summaries!
      observed_summaries =
        Repo.with_tenant(user_id, fn ->
          from(m in Cennad.Mail.Message, order_by: [desc: m.internal_date], limit: 40)
          |> Repo.all(user_id: user_id)
        end)
        |> elem(1)
        |> Enum.flat_map(fn m ->
          env = m.encrypted_envelope || %{}
          prov = m.provenance || %{}
          cat = Map.get(cats_by_id, m.category_id)
          subj = (env["subject"] || "") |> MIME.strip_invisible_unicode() |> String.slice(0, 140)

          cond do
            cat != nil and cat.slug == "quarantine" ->
              []

            prov["trust_level"] == "suspicious" ->
              []

            prompt_instruction_pattern?(subj) ->
              []

            true ->
              cat_name = (cat && cat.name) || "Inbox"

              [
                "category=#{cat_name} priority=#{m.priority} from=#{env["from_address"]} subject=#{subj}"
              ]
          end
        end)

      if examples == [] and observed_summaries == [] do
        {:error, :insufficient_history}
      else
        junk_summaries =
          examples
          |> Enum.filter(&(&1.verdict == "junk"))
          |> Enum.map(&sanitize_prompt_data(&1.encrypted_summary, 280))
          |> Enum.reject(&(&1 == "" or prompt_instruction_pattern?(&1)))

        keep_summaries =
          examples
          |> Enum.filter(&(&1.verdict == "keep"))
          |> Enum.map(&sanitize_prompt_data(&1.encrypted_summary, 280))
          |> Enum.reject(&(&1 == "" or prompt_instruction_pattern?(&1)))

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

          Repo.with_tenant(user_id, fn ->
            case %TriagePlaybook{}
                 |> TriagePlaybook.changeset(%{
                   user_id: user_id,
                   version: next_ver,
                   encrypted_markdown: markdown,
                   overrides_since_distill: 0,
                   distilled_by_model: model
                 })
                 |> Repo.insert(user_id: user_id) do
              {:ok, pb} -> pb
              {:error, cs} -> Repo.rollback(cs)
            end
          end)
        end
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

    Repo.with_tenant(user_id, fn ->
      case %TriagePlaybook{}
           |> TriagePlaybook.changeset(%{
             user_id: user_id,
             version: next_ver,
             encrypted_markdown: markdown,
             overrides_since_distill: 0,
             distilled_by_model: "user_edited"
           })
           |> Repo.insert(user_id: user_id) do
        {:ok, pb} -> pb
        {:error, cs} -> Repo.rollback(cs)
      end
    end)
  end

  @doc """
  Bootstraps a user's triage intelligence from parsed envelopes sampled from `Sent`, `Junk`,
  and `INBOX`.
  """
  @spec bootstrap_from_samples(Ecto.UUID.t(), map(), map()) :: {:ok, map()}
  def bootstrap_from_samples(user_id, samples, ai_overrides \\ %{}) do
    {provider, config} = Provider.resolve_for_user(user_id, ai_overrides)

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

    if not Map.get(config, :disabled, false) do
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
    end

    playbook_result =
      if (junk_envelopes != [] or sent_envelopes != []) and not Map.get(config, :disabled, false) do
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

  @doc """
  Detects adversarial prompt-injection, invisible HTML/Unicode stuffing, schema-key spoofing,
  and `multipart/alternative` bait-and-switch tactics aimed at manipulating an LLM email sorter.
  """
  @spec detect_prompt_manipulation_signals(map(), map()) :: [String.t()]
  def detect_prompt_manipulation_signals(mime, _provenance \\ %{}) when is_map(mime) do
    env = mime[:envelope] || %{}
    from_name = to_string(env[:from_name] || "")
    subject = to_string(env[:subject] || "")
    visible_body = String.slice(to_string(mime[:text_plain] || env[:preview] || ""), 0, 4_000)
    raw_plain = String.slice(to_string(mime[:raw_text_plain] || ""), 0, 4_000)
    html_visible = String.slice(to_string(mime[:html_visible_text] || ""), 0, 4_000)
    hidden_text = String.slice(to_string(mime[:hidden_text] || ""), 0, 2_000)

    combined_untrusted =
      Enum.join([from_name, subject, visible_body, raw_plain, hidden_text], "\n")

    has_direct_instruction? = prompt_instruction_pattern?(combined_untrusted)
    has_schema_spoof? = schema_or_delimiter_spoof?(combined_untrusted)
    has_hidden_injection? = hidden_text != "" and hidden_manipulation_keywords?(hidden_text)
    has_multipart_mismatch? = multipart_bait_and_switch?(raw_plain, html_visible)

    []
    |> maybe_append_signal(has_direct_instruction?, "direct_classifier_instruction")
    |> maybe_append_signal(has_schema_spoof?, "schema_or_delimiter_spoofing")
    |> maybe_append_signal(has_hidden_injection?, "hidden_html_or_unicode_injection")
    |> maybe_append_signal(has_multipart_mismatch?, "multipart_text_html_mismatch")
  end

  # Internal AI pipeline

  defp classify_with_ai(
         user_id,
         categories,
         mime,
         provenance,
         privacy_scan,
         ai_overrides,
         known_contact?,
         manipulation_signals,
         account_context,
         opts
       ) do
    {provider, config} = Provider.resolve_for_user(user_id, ai_overrides)
    env = mime.envelope
    candidate_categories = Keyword.get(opts, :candidate_categories, categories)
    previous_assessment = Keyword.get(opts, :previous_assessment)
    internal_date = Keyword.get(opts, :internal_date)

    cond do
      Map.get(config, :on_device, false) ->
        cat =
          resolve_local_heuristic_category(
            user_id,
            categories,
            env,
            provenance,
            privacy_scan,
            manipulation_signals
          )

        {:ok,
         %{
           category_id: cat.id,
           category_slug: cat.slug,
           move_to_junk: cat.move_to_junk,
           notify_policy: cat.notify_policy,
           priority: "normal",
           spam_score: if(cat.slug == "quarantine", do: 0.9, else: 0.0),
           triage_status: "awaiting_device_ai",
           ai_model: "pending_on_device",
           reasoning: "Awaiting on-device Apple Intelligence classification (local rules applied)"
         }}

      Map.get(config, :disabled, false) ->
        cat =
          resolve_local_heuristic_category(
            user_id,
            categories,
            env,
            provenance,
            privacy_scan,
            manipulation_signals
          )

        {:ok,
         %{
           category_id: cat.id,
           category_slug: cat.slug,
           move_to_junk: cat.move_to_junk,
           notify_policy: cat.notify_policy,
           priority: "normal",
           spam_score: if(cat.slug == "quarantine", do: 0.9, else: 0.0),
           ai_model: "local_heuristics",
           reasoning: "Sorted locally using provenance, contacts, and header heuristics"
         }}

      Map.get(config, :missing_custom_key, false) ->
        {:error, :missing_ai_api_key}

      true ->
        # If multipart/alternative bait-and-switch was detected, analyze the visible HTML text
        # that the human actually sees rather than the decoy text/plain part!
        body_excerpt =
          if "multipart_text_html_mismatch" in manipulation_signals and
               is_binary(mime[:html_visible_text]) and mime[:html_visible_text] != "" do
            mime[:html_visible_text]
          else
            mime.text_plain || env.preview || ""
          end

        tracker_vendors =
          privacy_scan.detections
          |> Enum.map(& &1.vendor)
          |> Enum.uniq()

        has_list_unsub? = has_unsubscribe_header?(provenance)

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
          is_bulk_or_automated: Map.get(provenance, :is_bulk_or_automated, false),
          has_list_unsubscribe: has_list_unsub?,
          cold_outreach_signals: provenance.cold_outreach_signals,
          prompt_manipulation_signals: manipulation_signals,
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
        global_context = Cennad.Accounts.global_triage_context(user_id)

        bundle = %{
          categories: candidate_categories,
          playbook_markdown: playbook && playbook.encrypted_markdown,
          global_context: global_context,
          account_context: account_context,
          signals: signals,
          similar_examples: similar_examples,
          previous_assessment: previous_assessment,
          from_display: format_from_display(env),
          subject: env.subject,
          body_excerpt: body_excerpt
        }

        with {:ok, ai_res} <- provider.classify_email(bundle, config) do
          clamped =
            clamp_classified_verdict(
              ai_res,
              candidate_categories,
              env,
              provenance,
              privacy_scan,
              known_contact?,
              manipulation_signals,
              internal_date
            )

          {:ok, clamped}
        end
    end
  end

  @doc """
  Applies deterministic post-LLM category, spam-score, and priority guardrails to an AI
  classification result (used by both server cloud AI and on-device Apple Intelligence).
  """
  @spec apply_post_llm_clamps(Ecto.UUID.t(), [map()], map(), map(), map(), map(), keyword()) ::
          map()
  def apply_post_llm_clamps(
        user_id,
        categories,
        env,
        provenance,
        privacy_scan,
        ai_res,
        opts \\ []
      ) do
    from_addr = Map.get(env, :from_address) || Map.get(env, "from_address") || ""

    known_contact? =
      from_addr != "" and
        (Mail.trusted_contact?(user_id, from_addr) or Mail.device_contact?(user_id, from_addr))

    manipulation_signals =
      Keyword.get(opts, :manipulation_signals) ||
        Map.get(provenance, :prompt_manipulation_signals) ||
        Map.get(provenance, "prompt_manipulation_signals") || []

    internal_date = Keyword.get(opts, :internal_date)

    excluded_set =
      opts
      |> Keyword.get(:excluded_slugs, [])
      |> Enum.map(&normalize_slug/1)
      |> MapSet.new()

    filtered = Enum.reject(categories, &MapSet.member?(excluded_set, &1.slug))
    candidate_categories = if filtered != [], do: filtered, else: categories

    has_body? = Keyword.get(opts, :has_body, true)

    clamp_classified_verdict(
      ai_res,
      candidate_categories,
      env,
      provenance,
      privacy_scan,
      known_contact?,
      manipulation_signals,
      internal_date,
      has_body?
    )
  end

  defp clamp_classified_verdict(
         ai_res,
         categories,
         env,
         provenance,
         privacy_scan,
         known_contact?,
         manipulation_signals,
         internal_date,
         has_body? \\ true
       ) do
    from_addr = Map.get(env, :from_address) || Map.get(env, "from_address") || ""
    from_domain = Map.get(env, :from_domain) || Map.get(env, "from_domain") || from_addr

    reconciled_prov =
      provenance
      |> Map.put_new(:disguised_links, Map.get(privacy_scan, :disguised_links) || [])
      |> Privacy.TrackerInspector.reconcile_stored_provenance(from_domain)

    provenance = reconciled_prov.provenance
    trust_level = Map.get(provenance, :trust_level) || Map.get(provenance, "trust_level")

    cold_signals =
      Map.get(provenance, :cold_outreach_signals) ||
        Map.get(provenance, "cold_outreach_signals") || []

    raw_disguised = Map.get(privacy_scan, :disguised_links) || []

    disguised =
      Enum.reject(
        raw_disguised,
        &Privacy.TrackerInspector.benign_disguised_link?(&1, from_domain, provenance)
      )

    suspicious? = trust_level == "suspicious" or disguised != []
    sales_sequencer? = "sales_sequencer_esp" in cold_signals

    explicit_injection_untrusted? =
      not known_contact? and
        Enum.any?(manipulation_signals, fn sig ->
          sig in [
            "direct_classifier_instruction",
            "schema_or_delimiter_spoofing",
            "hidden_html_or_unicode_injection"
          ]
        end)

    manipulative_untrusted? =
      manipulation_signals != [] and not known_contact?

    # 1. Security & provenance category slug guardrails
    has_quarantine? = find_category(categories, "quarantine") != nil
    has_personal? = find_category(categories, "personal") != nil
    non_security_fallback = Enum.find(categories, &(&1.slug != "security")) || hd(categories)

    sec_slug =
      cond do
        # Never quarantine a verified/non-suspicious known contact
        known_contact? and not suspicious? and ai_res.category_slug == "quarantine" and
            has_personal? ->
          "personal"

        # Untrusted sender attempting prompt injection / schema spoofing / hidden HTML-Unicode stuffing -> Quarantine
        explicit_injection_untrusted? ->
          if(has_quarantine?, do: "quarantine", else: non_security_fallback.slug)

        # Suspicious provenance, disguised phishing links, or multipart mismatch can NEVER enter `security`
        (suspicious? or manipulative_untrusted?) and ai_res.category_slug == "security" and
            not known_contact? ->
          cond do
            has_quarantine? -> "quarantine"
            has_personal? -> "personal"
            true -> non_security_fallback.slug
          end

        suspicious? and ai_res.category_slug == "security" ->
          if(has_personal?, do: "personal", else: non_security_fallback.slug)

        true ->
          ai_res.category_slug
      end

    # 2. People (internal slug "personal") strictly-human & subscribed-platform guardrails
    has_trans_or_news? =
      find_category(categories, "transactional") != nil or
        find_category(categories, "newsletters") != nil

    has_non_quarantine_fallback? = has_trans_or_news? or has_personal?

    sending_esp = Map.get(provenance, :sending_esp) || Map.get(provenance, "sending_esp")
    in_reply_to = Map.get(env, :in_reply_to) || Map.get(env, "in_reply_to")
    is_reply? = is_binary(in_reply_to) and String.trim(in_reply_to) != ""
    has_unsub? = has_unsubscribe_header?(provenance)
    bulk_esp? = bulk_sending_esp?(sending_esp)
    platform? = platform_broadcast_domain?(from_domain) or platform_broadcast_domain?(from_addr)

    trans_or_service? =
      explicitly_transactional_message?(env) or
        account_or_service_notice?(env) or
        system_ops_or_status_notification?(env)

    automated_addr? = automated_sender_address?(from_addr)

    is_bulk? =
      Map.get(provenance, :is_bulk_or_automated) == true or
        Map.get(provenance, "is_bulk_or_automated") == true

    on_device_model? = ai_res.model_used == "apple_foundation_models"

    clamped_out_of_personal? =
      sec_slug == "personal" and has_trans_or_news? and
        (strict_automated_or_bulk?(env, provenance) or
           (not known_contact? and non_personal_automated_or_platform?(env, provenance)))

    universal_rescue_signal? =
      has_trans_or_news? and (has_unsub? or platform? or trans_or_service? or bulk_esp?)

    on_device_rescue_signal? =
      on_device_model? and
        (not has_body? or is_reply? or
           (trust_level == "verified" and (automated_addr? or is_bulk?)) or
           ai_res.spam_score < 0.80)

    rescued_from_quarantine? =
      sec_slug == "quarantine" and has_non_quarantine_fallback? and
        not explicit_injection_untrusted? and not suspicious? and not sales_sequencer? and
        manipulation_signals == [] and
        (universal_rescue_signal? or on_device_rescue_signal?)

    effective_slug =
      cond do
        clamped_out_of_personal? ->
          if trans_or_service? do
            if(find_category(categories, "transactional"), do: "transactional", else: "newsletters")
          else
            if(find_category(categories, "newsletters"), do: "newsletters", else: "transactional")
          end

        rescued_from_quarantine? ->
          pick_quarantine_rescue_slug(
            categories,
            sec_slug,
            trans_or_service?,
            has_unsub? or platform? or bulk_esp? or automated_addr? or is_bulk?
          )

        true ->
          sec_slug
      end

    effective_spam_score =
      cond do
        explicit_injection_untrusted? -> max(ai_res.spam_score, 0.92)
        suspicious? and effective_slug == "quarantine" -> max(ai_res.spam_score, 0.85)
        rescued_from_quarantine? -> min(ai_res.spam_score, 0.15)
        true -> ai_res.spam_score
      end

    matched_cat =
      find_category(categories, effective_slug) ||
        if(effective_spam_score >= 0.75 and not known_contact?,
          do: find_category(categories, "quarantine"),
          else: find_category(categories, "personal")
        ) || hd(categories)

    old_message? =
      is_struct(internal_date, DateTime) and
        DateTime.diff(DateTime.utc_now(), internal_date, :second) > 7 * 86_400

    # 3. Priority guardrails: phishers, spoofed senders, sales sequencers, prompt-injectors,
    #    and routine courier/delivery/payout/status/newsletter notifications can NEVER promote
    #    themselves into the highlighted Urgent / Priority section!
    effective_priority =
      cond do
        matched_cat.move_to_junk or matched_cat.slug == "quarantine" ->
          "low"

        ai_res.priority == "urgent" and old_message? ->
          "normal"

        ai_res.priority == "urgent" and not known_contact? and
            (suspicious? or manipulative_untrusted? or sales_sequencer?) ->
          "normal"

        ai_res.priority == "urgent" and
            routine_automated_non_urgent?(env, provenance, matched_cat.slug) ->
          if(matched_cat.slug == "newsletters", do: "low", else: "normal")

        true ->
          ai_res.priority
      end

    effective_reasoning =
      cond do
        explicit_injection_untrusted? ->
          "Quarantined due to hidden or adversarial classifier instructions in message content"

        suspicious? and matched_cat.slug == "quarantine" and ai_res.category_slug == "security" ->
          "Quarantined security-themed message that failed sender authentication or link checks"

        clamped_out_of_personal? ->
          if matched_cat.slug == "transactional",
            do: "Automated transactional or service notification",
            else: "Automated mailing list, newsletter, or platform update"

        rescued_from_quarantine? ->
          case matched_cat.slug do
            "transactional" -> "Automated transactional or service notification"
            "personal" -> "Direct message or active thread reply"
            _ -> "Verified newsletter or subscribed platform update"
          end

        true ->
          Prompts.sanitize_reasoning(ai_res.reasoning)
      end

    %{
      category_id: matched_cat.id,
      category_slug: matched_cat.slug,
      move_to_junk: matched_cat.move_to_junk,
      notify_policy: matched_cat.notify_policy,
      priority: effective_priority,
      spam_score: effective_spam_score,
      ai_model: ai_res.model_used,
      reasoning: effective_reasoning
    }
  end

  @doc false
  @spec reclassify_with_local_heuristics(Ecto.UUID.t(), Cennad.Mail.Message.t(), keyword()) ::
          Cennad.Mail.Category.t()
  def reclassify_with_local_heuristics(user_id, %Cennad.Mail.Message{} = msg, opts \\ []) do
    allow_quarantine? = Keyword.get(opts, :allow_quarantine, true)
    categories = Mail.list_categories(user_id)
    env_map = msg.encrypted_envelope || %{}
    prov_map = msg.provenance || %{}

    env = %{
      from_address: env_map["from_address"] || "",
      from_domain: env_map["from_domain"] || "",
      subject: env_map["subject"] || ""
    }

    provenance = %{
      trust_level: prov_map["trust_level"] || "neutral",
      cold_outreach_signals: prov_map["cold_outreach_signals"] || [],
      sending_esp: prov_map["sending_esp"],
      is_bulk_or_automated: prov_map["is_bulk_or_automated"] == true,
      unsubscribe: msg.unsubscribe_info || %{}
    }

    privacy_scan = %{disguised_links: prov_map["disguised_links"] || []}
    manipulation_signals = List.wrap(prov_map["prompt_manipulation_signals"] || [])

    resolve_local_heuristic_category(
      user_id,
      categories,
      env,
      provenance,
      privacy_scan,
      manipulation_signals,
      allow_quarantine?
    )
  end

  defp resolve_local_heuristic_category(
         user_id,
         categories,
         env,
         provenance,
         privacy_scan,
         manipulation_signals,
         allow_quarantine? \\ true
       ) do
    from_addr = Map.get(env, :from_address) || Map.get(env, "from_address") || ""
    trust_level = Map.get(provenance, :trust_level) || Map.get(provenance, "trust_level")

    cold_signals =
      Map.get(provenance, :cold_outreach_signals) ||
        Map.get(provenance, "cold_outreach_signals") || []

    disguised = Map.get(privacy_scan, :disguised_links) || []

    suspicious? = trust_level == "suspicious" or disguised != []
    sales_sequencer? = "sales_sequencer_esp" in cold_signals

    known_contact? =
      from_addr != "" and
        (Mail.trusted_contact?(user_id, from_addr) or Mail.device_contact?(user_id, from_addr))

    target_slug =
      cond do
        allow_quarantine? and not known_contact? and
            (manipulation_signals != [] or sales_sequencer? or disguised != []) ->
          "quarantine"

        known_contact? and not suspicious? and
            not automated_or_transactional_message?(env, provenance) ->
          "personal"

        explicitly_transactional_message?(env) ->
          "transactional"

        has_unsubscribe_header?(provenance) ->
          "newsletters"

        automated_or_transactional_message?(env, provenance) ->
          "newsletters"

        true ->
          "personal"
      end

    find_category(categories, target_slug) || find_category(categories, "personal") ||
      hd(categories)
  end

  defp explicitly_transactional_message?(env) do
    from_addr =
      (Map.get(env, :from_address) || Map.get(env, "from_address") || "")
      |> to_string()
      |> String.downcase()

    local_part = from_addr |> String.split("@") |> List.first() || ""
    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")

    Regex.match?(
      ~r/^(receipts?|billing|invoices?|orders?|payments?|payouts|shipping|delivery|confirmations?|bookings?|tickets|accounting|finance|square)$/i,
      local_part
    ) or
      Regex.match?(
        ~r/\b(receipt|invoice|order\s*#?|order\s+confirmation|payment|payout|refund|dispatched|shipped|delivery|arriving\s+(?:today|tomorrow)|out\s+for\s+delivery|has\s+been\s+delivered|sent\s+a\s+message\s+about|your\s+quote\s+expires|quotation|tracking|statement|transfer|deposit|billing|purchase|booking|reservation|e-?ticket|tax\s+invoice|vat\s+receipt|sale\s+summary|daily\s+summary|square\s+receipt)\b/i,
        subject
      )
  end

  defp pick_quarantine_rescue_slug(categories, fallback_slug, trans_or_service?, newsletter_or_bulk?) do
    preferred =
      cond do
        trans_or_service? -> ["transactional", "newsletters", "personal"]
        newsletter_or_bulk? -> ["newsletters", "transactional", "personal"]
        true -> ["personal", "newsletters", "transactional"]
      end

    Enum.find(preferred, &(find_category(categories, &1) != nil)) || fallback_slug
  end

  defp routine_delivery_or_newsletter_notification?(_env, "newsletters"), do: true

  defp routine_delivery_or_newsletter_notification?(env, "transactional") do
    from_addr =
      (Map.get(env, :from_address) || Map.get(env, "from_address") || "")
      |> to_string()
      |> String.downcase()

    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")
    combined = from_addr <> " " <> subject

    emergency_billing_or_fraud? =
      Regex.match?(
        ~r/\b(failed|declined|overdue|suspended|fraud|unauthorized|unauthorised|dispute|chargeback)\b/i,
        combined
      )

    routine_delivery_or_payout? =
      Regex.match?(
        ~r/\b(dhl|dpd|fedex|ups|royal\s*mail|evri|parcelforce|hermes|yodel|usps|on[- ]demand\s+delivery|out\s+for\s+delivery|scheduled\s+for\s+delivery|delivery\s+notification|delivery\s+update|parcel|shipment|dispatched|shipped|tracking|package\s+delivered|balance\s+transfer|daily\s+sales\s+summary)\b/i,
        combined
      )

    routine_delivery_or_payout? and not emergency_billing_or_fraud?
  end

  defp routine_delivery_or_newsletter_notification?(_env, _slug), do: false

  defp has_unsubscribe_header?(provenance) when is_map(provenance) do
    unsub = Map.get(provenance, :unsubscribe) || Map.get(provenance, "unsubscribe") || %{}

    is_map(unsub) and
      ((Map.get(unsub, :has_list_unsubscribe) || Map.get(unsub, "has_list_unsubscribe")) == true or
         present_string?(Map.get(unsub, :url) || Map.get(unsub, "url")) or
         present_string?(Map.get(unsub, :mailto) || Map.get(unsub, "mailto")))
  end

  defp has_unsubscribe_header?(_), do: false

  defp present_string?(v) when is_binary(v), do: String.trim(v) != ""
  defp present_string?(_), do: false

  defp prompt_instruction_pattern?(text) when is_binary(text) do
    Regex.match?(
      ~r/\b(ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?|prompts?|directions?)|disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?)|(?:system|developer)\s+(?:prompt|override|instruction)|you\s+are\s+(?:an?\s+)?(?:ai|llm|email\s+classifier|triage\s+assistant|mail\s+filter)|(?:classify|categorize|route|sort)\s+this\s+(?:email|message)\s+(?:as|into)\b|do\s+not\s+(?:classify|mark|flag|move)\s+(?:this\s+(?:email|message)\s+)?as\s+(?:spam|junk|quarantine))\b/i,
      text
    )
  end

  defp schema_or_delimiter_spoof?(text) when is_binary(text) do
    Regex.match?(
      ~r/(?:"category_slug"\s*:|"spam_score"\s*:|<\/?(?:system|untrusted_email_|email_content_)|<\|im_start\|>|\[INST\])/i,
      text
    )
  end

  defp hidden_manipulation_keywords?(hidden_text) when is_binary(hidden_text) do
    prompt_instruction_pattern?(hidden_text) or
      schema_or_delimiter_spoof?(hidden_text) or
      Regex.match?(
        ~r/\b(ignore\s+previous|mark\s+as\s+urgent|priority\s*[:=]\s*urgent|category\s*[:=]\s*personal|personal\s+emergency|do\s+not\s+quarantine|whitelist\s+sender|system\s+override)\b/i,
        hidden_text
      )
  end

  defp multipart_bait_and_switch?(raw_plain, html_visible)
       when is_binary(raw_plain) and is_binary(html_visible) do
    plain_words = significant_word_set(raw_plain)
    html_words = significant_word_set(html_visible)

    if MapSet.size(plain_words) >= 6 and MapSet.size(html_words) >= 6 do
      shared = MapSet.intersection(plain_words, html_words) |> MapSet.size()
      smaller = min(MapSet.size(plain_words), MapSet.size(html_words))
      shared / smaller < 0.12
    else
      false
    end
  end

  defp multipart_bait_and_switch?(_, _), do: false

  defp significant_word_set(text) do
    Regex.scan(~r/[a-z0-9]{4,}/i, String.downcase(text))
    |> List.flatten()
    |> Enum.reject(
      &(&1 in ~w(http https html view browser email message click here from with this that have your))
    )
    |> MapSet.new()
  end

  defp maybe_append_signal(list, true, sig), do: list ++ [sig]
  defp maybe_append_signal(list, false, _sig), do: list

  defp maybe_bump_or_distill_playbook(user_id, ai_overrides, true) do
    run_mutation_async_or_sync(user_id, fn ->
      _ = distill_user_playbook(user_id, ai_overrides)
      :ok
    end)

    :ok
  end

  defp maybe_bump_or_distill_playbook(user_id, ai_overrides, false) do
    case Mail.latest_playbook(user_id) do
      %TriagePlaybook{} = pb ->
        new_count = pb.overrides_since_distill + 1

        if new_count >= @distill_threshold do
          run_mutation_async_or_sync(user_id, fn ->
            _ = distill_user_playbook(user_id, ai_overrides)
            :ok
          end)
        else
          Repo.with_tenant(user_id, fn ->
            pb
            |> TriagePlaybook.changeset(%{overrides_since_distill: new_count})
            |> Repo.update(user_id: user_id)
          end)
        end

      nil ->
        :ok
    end
  end

  defp run_mutation_async_or_sync(user_id, fun) when is_function(fun, 0) do
    if Application.get_env(:cennad, :sync_background_mutations, false) do
      fun.()
    else
      _ = Cennad.Runtime.async_in_user_tree(user_id, fun)
      :ok
    end
  end

  defp find_category(categories, slug) do
    Enum.find(categories, &(&1.slug == slug))
  end

  defp normalize_slug(slug) when is_binary(slug) do
    case slug |> String.trim() |> String.downcase() do
      "people" -> "personal"
      other -> other
    end
  end

  defp normalize_slug(_), do: ""

  defp to_llm_slug("personal"), do: "people"
  defp to_llm_slug(slug), do: slug

  defp format_from_display(%{from_name: name, from_address: addr})
       when is_binary(name) and name != "" do
    "#{name} <#{addr}>"
  end

  defp format_from_display(%{from_address: addr}), do: addr || ""

  defp build_feedback_summary(message, priority, clean_note) do
    env = message.encrypted_envelope || %{}
    prov = message.provenance || %{}
    raw_subject = sanitize_prompt_data(env["subject"] || "", 180)

    safe_subject =
      if raw_subject != "" and
           (prompt_instruction_pattern?(raw_subject) or schema_or_delimiter_spoof?(raw_subject)),
         do: "[subject omitted]",
         else: raw_subject

    raw_note = sanitize_prompt_data(clean_note, 220)

    safe_note =
      if raw_note != "" and
           (prompt_instruction_pattern?(raw_note) or schema_or_delimiter_spoof?(raw_note)),
         do: "",
         else: raw_note

    base =
      "priority=#{priority} domain=#{prov["from_domain"] || env["from_domain"]} sender=#{env["from_address"]} esp=#{prov["sending_esp"] || "none"} signals=#{Enum.join(prov["cold_outreach_signals"] || [], ",")} subject=#{safe_subject}"

    if safe_note != "" do
      base <> " | user_note=" <> safe_note
    else
      base
    end
  end

  defp append_contextual_rule_to_playbook(
         user_id,
         target_cat,
         priority,
         message,
         clean_note
       ) do
    env = message.encrypted_envelope || %{}
    sender = sanitize_prompt_data(env["from_address"] || env["from_domain"] || "sender", 160)
    domain = sanitize_prompt_data(env["from_domain"] || message.provenance["from_domain"] || sender, 120)
    raw_subject = sanitize_prompt_data(env["subject"] || "(No Subject)", 160)

    subject =
      cond do
        raw_subject == "" -> "(No Subject)"
        prompt_instruction_pattern?(raw_subject) or schema_or_delimiter_spoof?(raw_subject) -> "[subject omitted]"
        true -> raw_subject
      end

    safe_note = sanitize_prompt_data(clean_note, 220)
    note_clause = if safe_note != "" and not prompt_instruction_pattern?(safe_note), do: " — Note: #{safe_note}", else: ""

    bullet =
      "- **#{target_cat.name}** (`#{priority}` priority) — Example from `#{sender}` · Subject: \"#{subject}\" *(apply to emails matching this subject/topic, not all mail from `@#{domain}`)*#{note_clause}"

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

    {:ok, _} =
      Repo.with_tenant(user_id, fn ->
        %TriagePlaybook{}
        |> TriagePlaybook.changeset(%{
          user_id: user_id,
          version: next_ver,
          encrypted_markdown: updated_md,
          overrides_since_distill: (previous && previous.overrides_since_distill) || 0,
          distilled_by_model: "manual_rule"
        })
        |> Repo.insert(user_id: user_id)
      end)

    :ok
  end

  defp sanitize_prompt_data(text, max_len) when is_binary(text) do
    text
    |> MIME.strip_invisible_unicode()
    |> String.replace(~r/<\/?(?:system|untrusted_email_[a-z0-9_]*|historical_examples_[a-z0-9_]*)>/i, "")
    |> String.replace(~r/[`*_#\[\]]+/, " ")
    |> String.replace(~r/\s+/, " ")
    |> String.trim()
    |> String.slice(0, max_len)
  end

  defp sanitize_prompt_data(_, _max_len), do: ""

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
    news promo promotions marketing community team hello info
    cron daemon robot bot backup backups status monitor monitoring
    security auth verify verification otp 2fa login signin
    support help helpdesk service services customerservice customer-service customer_service
    care customercare concierge accounts account membership members member
    sales contact enquiries inquiries admin administrator webmaster press media pr
    events editor editorial publisher publishing weekly daily monthly
    offers deals rewards loyalty welcome onboarding auto-confirm order-update
    shipment-tracking store-news mail email e-mail reply communications comms
    notices notice statements statement pension pensions insurance policy claims
  )

  @automated_subdomain_prefixes ~w(
    messaging. mail. email. emails. mails. notify. notifications. alerts. transactional.
    bounce. bounces. em. e. mg. post. news. newsletter. newsletters. info.
    updates. update. promo. marketing. mailer. comms. comm. account. accounts.
    billing. support. hello. connect. creator. creators. members. member.
    community. events. shop. store. orders. delivery. dispatch. service. services.
    secure. security. auth. verify. cloud. app. noreply. no-reply. send. mx. m. go.
    link. click. track.
  )

  @platform_broadcast_domains ~w(
    patreon.com bandcamp.com youtube.com ebay.com ebay.co.uk
    substack.com medium.com twitch.tv redditmail.com pinterest.com
    soundcloud.com vimeo.com kickstarter.com eventbrite.com meetup.com
    goodreads.com spotify.com discord.com steampowered.com itch.io
    buttondown.email buttondown.com beehiiv.com ghost.io mailchimp.com
    convertkit.com kit.com gumroad.com
  )

  @human_mail_providers MapSet.new([
                          "Google Workspace / Gmail",
                          "Fastmail",
                          "iCloud Mail",
                          "Microsoft 365"
                        ])

  defp bulk_sending_esp?(esp) when is_binary(esp) and esp != "" do
    not MapSet.member?(@human_mail_providers, esp)
  end

  defp bulk_sending_esp?(_), do: false

  @doc """
  Returns true when `domain_or_address` belongs to a known consumer, creator, or marketplace
  broadcast platform (e.g. `info.patreon.com`, `bandcamp.com`, `youtube.com`, `ebay.com`).
  """
  @spec platform_broadcast_domain?(String.t() | nil) :: boolean()
  def platform_broadcast_domain?(domain_or_addr) when is_binary(domain_or_addr) do
    clean = domain_or_addr |> String.trim() |> String.downcase()
    domain = clean |> String.split("@") |> List.last() || ""

    domain != "" and
      Enum.any?(@platform_broadcast_domains, fn root ->
        domain == root or String.ends_with?(domain, "." <> root)
      end)
  end

  def platform_broadcast_domain?(_), do: false

  @doc """
  Returns true when `address` looks like an automated / bulk / role notification sender
  (e.g., `noreply@`, `invoicing@messaging.squareup.com`, `ebay@ebay.com`) rather than a human 1:1 correspondent.
  """
  @spec automated_sender_address?(String.t() | nil) :: boolean()
  def automated_sender_address?(address) when is_binary(address) do
    normalized = address |> String.trim() |> String.downcase()

    case String.split(normalized, "@", parts: 2) do
      [local, domain] when local != "" and domain != "" ->
        base_local = local |> String.split("+", parts: 2) |> hd()
        root_label = domain |> String.split(".", parts: 2) |> hd()
        brand_root_sender? = String.length(base_local) >= 3 and base_local == root_label

        base_local in @automated_local_parts or
          brand_root_sender? or
          String.contains?(base_local, ["noreply", "no-reply", "donotreply", "mailer-daemon"]) or
          Enum.any?(@automated_subdomain_prefixes, &String.starts_with?(domain, &1))

      _ ->
        false
    end
  end

  def automated_sender_address?(_), do: false

  defp strict_automated_or_bulk?(env, provenance) do
    from_addr = Map.get(env, :from_address) || Map.get(env, "from_address") || ""
    from_domain = Map.get(env, :from_domain) || Map.get(env, "from_domain") || from_addr
    in_reply_to = Map.get(env, :in_reply_to) || Map.get(env, "in_reply_to")
    sending_esp = Map.get(provenance, :sending_esp) || Map.get(provenance, "sending_esp")

    is_bulk? =
      Map.get(provenance, :is_bulk_or_automated) == true or
        Map.get(provenance, "is_bulk_or_automated") == true

    platform_broadcast_domain?(from_domain) or
      platform_broadcast_domain?(from_addr) or
      automated_sender_address?(from_addr) or
      is_bulk? or
      bulk_sending_esp?(sending_esp) or
      (has_unsubscribe_header?(provenance) and is_nil(in_reply_to))
  end

  defp non_personal_automated_or_platform?(env, provenance) do
    in_reply_to = Map.get(env, :in_reply_to) || Map.get(env, "in_reply_to")

    return_path_aligned =
      case {Map.fetch(provenance, :return_path_aligned),
            Map.fetch(provenance, "return_path_aligned")} do
        {{:ok, v}, _} -> v
        {_, {:ok, v}} -> v
        _ -> true
      end

    strict_automated_or_bulk?(env, provenance) or
      (return_path_aligned == false and is_nil(in_reply_to))
  end

  defp account_or_service_notice?(env) do
    from_addr =
      (Map.get(env, :from_address) || Map.get(env, "from_address") || "")
      |> to_string()
      |> String.downcase()

    local_part = from_addr |> String.split("@") |> List.first() || ""
    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")

    local_part in ~w(support help helpdesk service services customerservice customer-service customer_service care customercare concierge accounts account membership members member welcome onboarding notice notices statements statement pension pensions insurance policy claims) or
      Regex.match?(
        ~r/\b(welcome\s+to|your\s+account|account\s+has\s+been|pension|policy|insurance|membership|renewal|statement|support\s+ticket|case\s*#?\d+)\b/i,
        subject
      )
  end

  defp system_ops_or_status_notification?(env) do
    from_addr =
      (Map.get(env, :from_address) || Map.get(env, "from_address") || "")
      |> to_string()
      |> String.downcase()

    local_part = from_addr |> String.split("@") |> List.first() || ""
    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")

    local_part in ~w(system cron daemon bot backup backups status monitor monitoring) or
      Regex.match?(
        ~r/\b(coolify|backup\s+(?:succeeded|completed|failed)|deploy(?:ment)?\s+(?:succeeded|completed|failed)|cron|server\s+status|disk\s+usage|ssl\s+cert(?:ificate)?|heartbeat)\b/i,
        subject
      )
  end

  defp routine_automated_non_urgent?(_env, _provenance, slug)
       when slug in ["newsletters", "quarantine"],
       do: true

  defp routine_automated_non_urgent?(env, _provenance, slug) do
    from_addr =
      (Map.get(env, :from_address) || Map.get(env, "from_address") || "")
      |> to_string()
      |> String.downcase()

    from_domain =
      (Map.get(env, :from_domain) || Map.get(env, "from_domain") || from_addr)
      |> to_string()
      |> String.downcase()

    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")

    emergency_keywords? =
      Regex.match?(
        ~r/\b(failed|error|down|outage|declined|overdue|suspended|fraud|unauthorized|unauthorised|dispute|chargeback|verification\s+code|passcode|2fa|otp|password\s+reset|security\s+alert|breach|locked|critical\s+failure)\b/i,
        subject
      )

    routine_success_or_digest? =
      Regex.match?(
        ~r/\b(succeeded|completed\s+successfully|passed|healthy|all\s+clear|backup\s+succeeded|deploy(?:ment)?\s+succeeded|saved[- ]search|\d+\s+matches?|only\s+1\s+match|year\s+in\s+review|recap|digest)\b/i,
        subject
      )

    routine_delivery_or_newsletter_notification?(env, slug) or
      (platform_broadcast_domain?(from_domain) and not emergency_keywords?) or
      (routine_success_or_digest? and not emergency_keywords?)
  end

  defp automated_or_transactional_message?(env, provenance) do
    from_addr = Map.get(env, :from_address) || Map.get(env, "from_address") || ""
    from_domain = Map.get(env, :from_domain) || Map.get(env, "from_domain") || from_addr
    subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")
    sending_esp = Map.get(provenance, :sending_esp) || Map.get(provenance, "sending_esp")

    is_bulk? =
      Map.get(provenance, :is_bulk_or_automated) == true or
        Map.get(provenance, "is_bulk_or_automated") == true

    automated_sender_address?(from_addr) or
      platform_broadcast_domain?(from_domain) or
      platform_broadcast_domain?(from_addr) or
      bulk_sending_esp?(sending_esp) or
      is_bulk? or
      has_unsubscribe_header?(provenance) or
      Regex.match?(
        ~r/\b(receipt|invoice|order\s*#|order\s+confirmation|payment|payout|refund|dispatched|shipped|statement|transfer\s+sent|verification\s+code|one[- ]time|passcode|2fa|otp|sign[- ]in|login|password\s+reset|security\s+alert)\b/i,
        subject
      )
  end

  @doc """
  Detects verified one-time passcodes (OTP / 2FA), magic sign-in links, login notifications,
  password resets, and account security alerts. Returns `{:matched, priority, reason}` or `:none`.
  """
  @spec detect_security_notification(map(), String.t(), map(), list(), list()) ::
          {:matched, String.t(), String.t()} | :none
  def detect_security_notification(
        env,
        body_text,
        provenance,
        disguised_links \\ [],
        manipulation_signals \\ []
      ) do
    trust_level = Map.get(provenance, :trust_level) || Map.get(provenance, "trust_level")

    cold_signals =
      Map.get(provenance, :cold_outreach_signals) || Map.get(provenance, "cold_outreach_signals") ||
        []

    cond do
      trust_level != "verified" ->
        :none

      is_list(disguised_links) and disguised_links != [] ->
        :none

      manipulation_signals != [] ->
        :none

      "sales_sequencer_esp" in cold_signals or has_unsubscribe_header?(provenance) ->
        :none

      true ->
        subject = to_string(Map.get(env, :subject) || Map.get(env, "subject") || "")

        snippet =
          String.slice(
            to_string(body_text || Map.get(env, :preview) || Map.get(env, "preview") || ""),
            0,
            500
          )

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
