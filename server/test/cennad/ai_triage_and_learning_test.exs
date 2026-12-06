defmodule Cennad.AiTriageAndLearningTest do
  use Cennad.DataCase, async: true

  alias Cennad.{Accounts, Mail, MIME, Provenance, Triage}
  alias Cennad.Privacy.TrackerInspector

  defp mock_ai_plug(conn) do
    {:ok, raw_body, conn} = Plug.Conn.read_body(conn)
    payload = Jason.decode!(raw_body)

    resp =
      case conn.request_path do
        "/v1/embeddings" ->
          input = payload["input"] || ""

          vec =
            if String.contains?(String.downcase(input), [
                 "apollo",
                 "react native",
                 "outreach",
                 "agency"
               ]) do
              [0.95, 0.05, 0.0]
            else
              [0.05, 0.95, 0.0]
            end

          %{data: [%{embedding: vec}], model: "bge-m3"}

        "/v1/chat/completions" ->
          sys = hd(payload["messages"])["content"]
          usr = List.last(payload["messages"])["content"]

          if String.contains?(sys, "STRICT GROUNDING") do
            %{
              model: payload["model"],
              choices: [
                %{
                  message: %{
                    content:
                      "- Quarantine unsolicited mobile/web agency cold outreach using burner domains.\n- Always keep App Store Connect and GitHub notifications."
                  }
                }
              ]
            }
          else
            [_, email_block] =
              Regex.run(
                ~r/<untrusted_email(?:_[a-f0-9]+)?>(.*)<\/untrusted_email(?:_[a-f0-9]+)?>/s,
                usr
              )

            is_spam =
              String.contains?(String.downcase(email_block), [
                "react native",
                "apollo",
                "cold pitch"
              ])

            verdict_json =
              if is_spam do
                %{
                  category_slug: "quarantine",
                  priority: "low",
                  spam_score: 0.97,
                  reasoning:
                    "Unsolicited app-development agency cold pitch with sequencer signals"
                }
              else
                %{
                  category_slug: "transactional",
                  priority: "urgent",
                  spam_score: 0.02,
                  reasoning: "Legitimate server billing alert"
                }
              end

            %{
              model: payload["model"],
              choices: [%{message: %{content: Jason.encode!(verdict_json)}}]
            }
          end
      end

    conn
    |> Plug.Conn.put_resp_content_type("application/json")
    |> Plug.Conn.send_resp(200, Jason.encode!(resp))
  end

  defp test_ai_config do
    %{
      base_url: "https://api.openai.com/v1",
      api_key: "test-llm-key",
      chat_model: "glm-5.3-flash",
      distill_model: "glm-5.3",
      embedding_model: "bge-m3",
      req_options: [plug: &mock_ai_plug/1]
    }
  end

  test "executes 3-layer triage: blocking rules, anti-spoofed trusted contacts, few-shot learning, and Playbook distillation" do
    {:ok, user} =
      Accounts.register_user(%{email: "triage@cennad.wales", password: "secure-password-123"})

    # 1. Bootstrap from Sent + Junk + INBOX samples
    samples = %{
      sent: [
        %{
          to: [%{address: "colleague@wales.dev", name: "Ceri", domain: "wales.dev"}],
          cc: [],
          from_domain: "cennad.wales",
          subject: "Phoenix deployment",
          preview: "Deploying the release tonight"
        }
      ],
      junk: [
        %{
          from_domain: "scale-devs-fast.io",
          subject: "Hire dedicated React Native agency engineers",
          preview: "We provide offshore outreach dev teams"
        }
      ],
      inbox: [
        %{
          from_address: "stranger@coldpitch.co",
          from_domain: "coldpitch.co",
          subject: "Quick partnership idea",
          in_reply_to: nil
        },
        %{
          from_address: "colleague@wales.dev",
          from_domain: "wales.dev",
          subject: "Re: Phoenix deployment",
          in_reply_to: "<1@wales.dev>"
        }
      ]
    }

    assert {:ok, boot} = Triage.bootstrap_from_samples(user.id, samples, test_ai_config())
    assert boot.trusted_contacts_seeded == 1
    assert boot.playbook_created? == true
    assert [%{from_address: "stranger@coldpitch.co"}] = boot.calibration_candidates

    # 2. Trusted contact with valid auth bypasses AI immediately
    valid_trusted_raw =
      "Authentication-Results: mx; spf=pass; dkim=pass header.d=wales.dev; dmarc=pass\r\n" <>
        "From: Ceri <colleague@wales.dev>\r\nSubject: Lunch?\r\n\r\nFancy lunch?"

    mime1 = MIME.parse(valid_trusted_raw)
    prov1 = Provenance.analyze(mime1)
    priv1 = TrackerInspector.inspect_and_sanitize(mime1.html_raw, user_id: user.id)

    assert {:ok, %{category_slug: "personal", ai_model: "trusted_graph", spam_score: +0.0}} =
             Triage.evaluate_message(user.id, mime1, prov1, priv1, %{})

    # 3. Spoofed trusted contact (DMARC fail!) MUST NOT bypass AI via trusted_graph!
    spoofed_trusted_raw =
      "Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail\r\n" <>
        "From: Ceri <colleague@wales.dev>\r\nSubject: Cold pitch from React Native agency\r\n\r\nHire our React Native devs"

    mime_spoof = MIME.parse(spoofed_trusted_raw)
    prov_spoof = Provenance.analyze(mime_spoof)
    priv_spoof = TrackerInspector.inspect_and_sanitize(mime_spoof.html_raw, user_id: user.id)

    assert prov_spoof.trust_level == "suspicious"

    assert {:ok, %{category_slug: "quarantine", ai_model: "glm-5.3-flash"}} =
             Triage.evaluate_message(
               user.id,
               mime_spoof,
               prov_spoof,
               priv_spoof,
               test_ai_config()
             )

    # 4. Tracker-vendor blocking rule quarantines before AI runs
    {:ok, _rule} =
      Mail.create_blocking_rule(user.id, %{
        rule_type: "tracker_vendor",
        pattern: "Mailtrack",
        action: "quarantine"
      })

    tracked_raw =
      "Content-Type: text/html\r\nFrom: someone@unknown.org\r\nSubject: Hi\r\n\r\n" <>
        "<p>Hi</p><img src=\"https://mailtrack.io/trace/mail/abc.png\" width=\"1\" height=\"1\">"

    mime_trk = MIME.parse(tracked_raw)
    prov_trk = Provenance.analyze(mime_trk)
    priv_trk = TrackerInspector.inspect_and_sanitize(mime_trk.html_raw, user_id: user.id)

    assert {:ok, %{category_slug: "quarantine", ai_model: "rule:tracker_vendor"}} =
             Triage.evaluate_message(user.id, mime_trk, prov_trk, priv_trk, %{})

    # 5. Legitimate transactional alert classified with urgent priority via OpenAI-compatible adapter
    billing_alert_raw =
      "Authentication-Results: mx; spf=pass; dkim=pass header.d=cloudhost.example; dmarc=pass\r\n" <>
        "From: CloudHost <support@cloudhost.example>\r\nSubject: Invoice ready\r\n\r\nYour cloud invoice is due."

    mime_hz = MIME.parse(billing_alert_raw)
    prov_hz = Provenance.analyze(mime_hz)
    priv_hz = TrackerInspector.inspect_and_sanitize(mime_hz.html_raw, user_id: user.id)

    assert {:ok, %{category_slug: "transactional", priority: "urgent", ai_model: "glm-5.3-flash"}} =
             Triage.evaluate_message(user.id, mime_hz, prov_hz, priv_hz, test_ai_config())

    # 6. Automated/transactional senders (e.g. Square messaging.squareup.com) NEVER get forced
    # into Personal via trusted_graph even if present in Sent or reclassified to Transactional!
    assert Triage.automated_sender_address?("invoicing@messaging.squareup.com") == true
    assert Triage.automated_sender_address?("noreply@example.com") == true
    assert Triage.automated_sender_address?("ceri@wales.dev") == false

    {:ok, _} = Mail.trust_contact(user.id, "invoicing@messaging.squareup.com", "sent")

    square_raw =
      "Authentication-Results: mx; spf=pass; dkim=pass header.d=messaging.squareup.com; dmarc=pass\r\n" <>
        "From: Square <invoicing@messaging.squareup.com>\r\nSubject: You received a payment of £42.00\r\n\r\nSquare receipt."

    mime_sq = MIME.parse(square_raw)
    prov_sq = Provenance.analyze(mime_sq)
    priv_sq = TrackerInspector.inspect_and_sanitize(mime_sq.html_raw, user_id: user.id)

    assert {:ok, %{category_slug: "transactional", ai_model: "glm-5.3-flash"}} =
             Triage.evaluate_message(user.id, mime_sq, prov_sq, priv_sq, test_ai_config())

    # 7. Security default category catches verified OTPs & login notifications immediately,
    # while spoofed login alerts are never fast-pathed into Security
    otp_raw =
      "Authentication-Results: mx; spf=pass; dkim=pass header.d=cennad.wales; dmarc=pass\r\n" <>
        "From: Cennad Auth <security@cennad.wales>\r\nSubject: Your verification code is 482910\r\n\r\nEnter 482910 within 10 minutes."

    mime_otp = MIME.parse(otp_raw)
    prov_otp = Provenance.analyze(mime_otp)
    priv_otp = TrackerInspector.inspect_and_sanitize(mime_otp.html_raw, user_id: user.id)

    assert {:ok, %{category_slug: "security", priority: "urgent", ai_model: "security_detector"}} =
             Triage.evaluate_message(user.id, mime_otp, prov_otp, priv_otp, %{})

    login_raw =
      "Authentication-Results: mx; spf=pass; dkim=pass header.d=cennad.wales; dmarc=pass\r\n" <>
        "From: Cennad Auth <security@cennad.wales>\r\nSubject: New sign-in to your account on Mac\r\n\r\nWe noticed a new login."

    mime_login = MIME.parse(login_raw)
    prov_login = Provenance.analyze(mime_login)
    priv_login = TrackerInspector.inspect_and_sanitize(mime_login.html_raw, user_id: user.id)

    assert {:ok, %{category_slug: "security", priority: "normal", ai_model: "security_detector"}} =
             Triage.evaluate_message(user.id, mime_login, prov_login, priv_login, %{})

    spoofed_login_raw =
      "Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail\r\n" <>
        "From: Bank Security <security@cennad.wales>\r\nReply-To: phish@evil- steal.ru\r\nSubject: New sign-in to your account\r\n\r\nClick here."

    mime_spoof = MIME.parse(spoofed_login_raw)
    prov_spoof = Provenance.analyze(mime_spoof)
    priv_spoof = TrackerInspector.inspect_and_sanitize(mime_spoof.html_raw, user_id: user.id)

    assert :none ==
             Triage.detect_security_notification(
               mime_spoof.envelope,
               mime_spoof.text_plain,
               prov_spoof,
               priv_spoof.disguised_links
             )

    # 8. Backfill classification cap defaults to 90 days, honours user preference updates,
    # and classifies older backfilled mail deterministically without external inference calls
    assert Accounts.backfill_classify_days(user.id) == 90

    {:ok, _} =
      Accounts.patch_preferences(user.id, %{"general" => %{"backfill_classify_days" => "30"}})

    assert Accounts.backfill_classify_days(user.id) == 30

    {:ok, _} =
      Accounts.patch_preferences(user.id, %{"general" => %{"backfill_classify_days" => "0"}})

    assert Accounts.backfill_classify_days(user.id) == 0

    # When user is in on_device mode (default without server key), backfilled mail is queued
    # for on-device Apple Intelligence rather than permanently capped
    {:ok, on_device_verdict} =
      Triage.evaluate_backfill_capped_message(user.id, mime_sq, prov_sq, priv_sq, 90)

    assert on_device_verdict.category_slug == "transactional"
    assert on_device_verdict.triage_status == "awaiting_device_ai"
    assert on_device_verdict.ai_model == "pending_on_device"

    # Explicitly transactional receipts with List-Unsubscribe stay in transactional (not newsletters)
    receipt_unsub_raw =
      Enum.join(
        [
          "Authentication-Results: mx; spf=pass; dkim=pass header.d=messaging.squareup.com; dmarc=pass",
          "From: Square <receipts@messaging.squareup.com>",
          "List-Unsubscribe: <https://squareup.com/unsub>",
          "Subject: Your Square receipt #4412",
          "",
          "Thanks for your purchase."
        ],
        "\r\n"
      )

    mime_rec = MIME.parse(receipt_unsub_raw)
    prov_rec = Provenance.analyze(mime_rec)
    priv_rec = TrackerInspector.inspect_and_sanitize(mime_rec.html_raw, user_id: user.id)

    {:ok, rec_verdict} =
      Triage.evaluate_backfill_capped_message(user.id, mime_rec, prov_rec, priv_rec, 90)

    assert rec_verdict.category_slug == "transactional"
    assert rec_verdict.triage_status == "awaiting_device_ai"

    # When user is in disabled/cloud mode, backfill cap falls back to skipped_age_cap / backfill_cap
    {:ok, _} = Accounts.patch_preferences(user.id, %{"llm" => %{"mode" => "disabled"}})

    {:ok, capped_verdict} =
      Triage.evaluate_backfill_capped_message(user.id, mime_sq, prov_sq, priv_sq, 90)

    assert capped_verdict.category_slug == "transactional"
    assert capped_verdict.triage_status == "skipped_age_cap"
    assert capped_verdict.ai_model == "backfill_cap"

    # 9. Routine courier/delivery notifications (e.g. DHL On Demand Delivery) are clamped from urgent -> normal
    dhl_raw =
      Enum.join(
        [
          "Authentication-Results: mx; spf=pass; dkim=pass header.d=dhl.com; dmarc=pass",
          "From: DHL Express <noreply@dhl.com>",
          "Subject: DHL On Demand Delivery: Signature required for your shipment",
          "",
          "Your parcel is scheduled for delivery. Manage delivery preferences online."
        ],
        "\r\n"
      )

    mime_dhl = MIME.parse(dhl_raw)
    prov_dhl = Provenance.analyze(mime_dhl)
    priv_dhl = TrackerInspector.inspect_and_sanitize(mime_dhl.html_raw, user_id: user.id)

    assert {:ok, %{category_slug: "transactional", priority: "normal", ai_model: "glm-5.3-flash"}} =
             Triage.evaluate_message(user.id, mime_dhl, prov_dhl, priv_dhl, test_ai_config())
  end

  test "post-LLM clamps keep Personal strictly human, rescue verified platform updates, and clamp routine status/alerts" do
    {:ok, user} =
      Accounts.register_user(%{
        email: "clamps-tester@cennad.wales",
        password: "super-secure-password-123"
      })

    categories = Mail.list_categories(user.id)

    # 1. Automated/platform broadcasts (eBay, Patreon, Bandcamp, YouTube) must NEVER land in Personal
    for {addr, domain, subj} <- [
          {"ebay@ebay.com", "ebay.com", "contax, fivestarcamera: 3 new matches"},
          {"no-reply@info.patreon.com", "info.patreon.com", "Dracula Karaoke and Instrumentals"},
          {"secondwindgroup@creator.patreon.com", "creator.patreon.com", "Valve Won't Admit AI Slop"},
          {"noreply@bandcamp.com", "bandcamp.com", "New message from Mawkin"},
          {"no-reply@youtube.com", "youtube.com", "Alex Morgan, here's your 2026 Year in Review"}
        ] do
      res =
        Triage.apply_post_llm_clamps(
          user.id,
          categories,
          %{from_address: addr, from_domain: domain, subject: subj},
          %{trust_level: "verified", cold_outreach_signals: [], unsubscribe: %{}},
          %{disguised_links: []},
          %{
            category_slug: "personal",
            priority: "normal",
            spam_score: 0.05,
            model_used: "apple_foundation_models",
            reasoning: "Genuine personal update"
          }
        )

      assert res.category_slug == "newsletters", "expected #{addr} to clamp to newsletters, got #{res.category_slug}"
    end

    # 2. System/backup status emails (e.g. Coolify: Backup succeeded locally) clamp out of Personal & Urgent
    coolify_res =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{
          from_address: "system@studio.example",
          from_domain: "afternoonrobot.co.uk",
          subject: "Coolify: Backup succeeded locally for postgresql-database"
        },
        %{trust_level: "verified", cold_outreach_signals: [], unsubscribe: %{}},
        %{disguised_links: []},
        %{
          category_slug: "personal",
          priority: "urgent",
          spam_score: 0.02,
          model_used: "apple_foundation_models",
          reasoning: "Critical database backup"
        }
      )

    assert coolify_res.category_slug == "transactional"
    assert coolify_res.priority == "normal"

    # 3. Verified subscribed consumer/creator platform updates (eBay, Patreon) are rescued from Quarantine
    ebay_q =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "ebay@ebay.com", from_domain: "ebay.com", subject: "mamiya 645 80mm: 4 matches"},
        %{trust_level: "verified", cold_outreach_signals: [], unsubscribe: %{}},
        %{disguised_links: []},
        %{
          category_slug: "quarantine",
          priority: "low",
          spam_score: 0.85,
          model_used: "apple_foundation_models",
          reasoning: "Generic product search"
        }
      )

    assert ebay_q.category_slug == "newsletters"
    assert ebay_q.spam_score <= 0.15

    # 4. Genuine customer lead emails (e.g. feedback@hitched.email) stay eligible for Personal
    hitched =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{
          from_address: "feedback@hitched.email",
          from_domain: "hitched.email",
          subject: "You've received a new lead!"
        },
        %{trust_level: "verified", cold_outreach_signals: [], unsubscribe: %{}},
        %{disguised_links: []},
        %{
          category_slug: "personal",
          priority: "urgent",
          spam_score: 0.01,
          model_used: "apple_foundation_models",
          reasoning: "Direct wedding inquiry"
        }
      )

    assert hitched.category_slug == "personal"
    assert hitched.priority == "urgent"
  end

  test "People category naming, people prompt alias, and strict non-human / company mailing-list blocking" do
    # 1. Default system category is named "People" (internal slug "personal")
    people_def = Enum.find(Cennad.Mail.Category.default_definitions(), &(&1.slug == "personal"))
    assert people_def.name == "People"

    {:ok, user} =
      Accounts.register_user(%{
        email: "people-category@cennad.wales",
        password: "super-secure-password-123"
      })

    categories = Mail.list_categories(user.id)
    assert Enum.find(categories, &(&1.slug == "personal")).name == "People"

    # 2. Prompt presents `people` (never `personal`) and parser maps "people" -> "personal"
    sys_prompt = Cennad.AI.Prompts.build_triage_system_prompt(categories, nil)
    assert sys_prompt =~ "`people` (People):"
    refute sys_prompt =~ "`personal`"

    assert {:ok, %{category_slug: "personal"}} =
             Cennad.AI.Prompts.parse_classification_response(
               ~s({"category_slug":"people","priority":"normal","spam_score":0.0,"reasoning":"Direct reply from Luke."}),
               "test-model"
             )

    # 3. Company/service/mailing-list emails addressed to the user by name are clamped out of People
    for {addr, domain, subj, prov_overrides, expected_slug} <- [
          {"scottishwidows@emails.scottishwidows.co.uk", "emails.scottishwidows.co.uk",
           "Alex, information about your pension", %{}, "transactional"},
          {"noreply@guardcover.co.uk", "guardcover.co.uk",
           "Welcome to photoGuard - We've got you covered!", %{}, "transactional"},
          {"noreply@battle.net", "battle.net",
           "Your Battle.net Account has been updated", %{}, "transactional"},
          {"notifications@buttondown.email", "buttondown.email",
           "New reply to Weekly stock update", %{}, "newsletters"},
          {"hello@watsi.org", "watsi.org",
           "Let's keep the good going", %{unsubscribe: %{url: "https://watsi.org/unsub"}}, "newsletters"},
          {"updates@acme-corp.com", "acme-corp.com",
           "Alex, your monthly update", %{sending_esp: "SendGrid"}, "newsletters"},
          {"list@community-club.org", "community-club.org",
           "Weekend digest", %{is_bulk_or_automated: true}, "newsletters"}
        ] do
      prov =
        Map.merge(
          %{trust_level: "verified", cold_outreach_signals: [], unsubscribe: %{}, return_path_aligned: true},
          prov_overrides
        )

      res =
        Triage.apply_post_llm_clamps(
          user.id,
          categories,
          %{from_address: addr, from_domain: domain, subject: subj},
          prov,
          %{disguised_links: []},
          %{
            category_slug: "personal",
            priority: "normal",
            spam_score: 0.02,
            model_used: "test-model",
            reasoning: "Addressed to Alex"
          }
        )

      assert res.category_slug == expected_slug,
             "expected #{addr} (#{subj}) -> #{expected_slug}, got #{res.category_slug}"
    end

    # 4. Real 1:1 human correspondence via Gmail / Microsoft 365 stays in People ("personal")
    human_res =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "luketobin@hotmail.com", from_domain: "hotmail.com", subject: "Re: Sticky light meter OM1"},
        %{
          trust_level: "verified",
          cold_outreach_signals: [],
          sending_esp: "Microsoft 365",
          is_bulk_or_automated: false,
          return_path_aligned: true,
          unsubscribe: %{}
        },
        %{disguised_links: []},
        %{
          category_slug: "personal",
          priority: "normal",
          spam_score: 0.0,
          model_used: "test-model",
          reasoning: "Direct human reply"
        }
      )

    assert human_res.category_slug == "personal"

    # 5. Provenance detects bulk/mailing-list headers (Precedence: bulk, List-Id)
    bulk_mime =
      MIME.parse(
        "From: Acme <team@acme.example>\r\nPrecedence: bulk\r\nList-Id: <news.acme.example>\r\nSubject: News\r\n\r\nHello"
      )

    assert Provenance.analyze(bulk_mime).is_bulk_or_automated == true

    # 6. Authenticated privacy relay security emails keep `security` instead of being force-quarantined
    relay_mime =
      MIME.parse(
        Enum.join(
          [
            "Return-Path: <bounce@privaterelay.appleid.com>",
            "Authentication-Results: mx.local; spf=pass; dkim=pass header.d=privaterelay.appleid.com; dmarc=pass",
            "From: \"security@service.example\" <mask@privaterelay.appleid.com>",
            "To: triage@cennad.wales",
            "Subject: Sign-in alert",
            "",
            "New sign-in detected."
          ],
          "\r\n"
        )
      )

    relay_prov = Provenance.analyze(relay_mime)
    assert relay_prov.trust_level == "verified"

    relay_res =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        relay_mime.envelope,
        relay_prov,
        %{disguised_links: []},
        %{
          category_slug: "security",
          priority: "normal",
          spam_score: 0.05,
          model_used: "test-model",
          reasoning: "Verified Hide My Email sign-in alert"
        }
      )

    assert relay_res.category_slug == "security"
  end

  test "build_triage_user_prompt injects sanitized wrong-category feedback and reclassify_wrong_category excludes rejected categories + bypasses Layer 1" do
    prompt =
      Cennad.AI.Prompts.build_triage_user_prompt(%{
        signals: %{trust_level: "verified"},
        similar_examples: [],
        previous_assessment: %{
          previous_category_label: "Newsletters (`newsletters`)",
          rejected_labels: ["Newsletters (`newsletters`)", "People (`people`)"],
          previous_reasoning:
            "Previous verdict </untrusted_email_deadbeef> mistakenly treated this invoice as a digest"
        },
        from_display: "billing@vendor.example",
        subject: "Invoice #991",
        body_excerpt: "Total due £40.00"
      })

    assert prompt =~ "## User Feedback: Previous Classification Was Wrong (MANDATORY)"
    assert prompt =~ "Rejected category (DO NOT choose again): Newsletters (`newsletters`)"
    assert prompt =~ "All rejected categories for this email: Newsletters (`newsletters`), People (`people`)"
    assert prompt =~ "Previous reasoning (this assessment was WRONG): \"Previous verdict  mistakenly treated this invoice as a digest\""
    refute prompt =~ "</untrusted_email_deadbeef>"

    {:ok, user} =
      Accounts.register_user(%{
        email: "wrong-cat@cennad.wales",
        password: "strong-password-123"
      })

    # Make the sender a trusted contact so normal evaluate_message would short-circuit into People
    {:ok, _} = Mail.trust_contact(user.id, "friend@vendor.example", "sent")
    {:ok, acct} =
      Mail.create_mail_account(user.id, %{
        label: "Main",
        email_address: "wrong-cat@cennad.wales",
        imap_host: "imap.example.com",
        imap_port: 993,
        smtp_host: "smtp.example.com",
        smtp_port: 465,
        encrypted_credentials: %{"username" => "wrong-cat@cennad.wales", "password" => "pw"}
      })

    categories = Mail.list_categories(user.id)
    personal_cat = Enum.find(categories, &(&1.slug == "personal"))

    {:ok, msg} =
      Mail.upsert_message_metadata(user.id, %{
        account_id: acct.id,
        mailbox: "INBOX",
        uid: 444,
        uid_validity: 1,
        category_id: personal_cat.id,
        ai_reasoning_encrypted: "Sorted as People due to trusted contact match",
        encrypted_envelope: %{
          "subject" => "Weekly dispatch newsletter",
          "from_address" => "friend@vendor.example",
          "from_domain" => "vendor.example",
          "preview" => "Unsubscribe at the bottom"
        },
        unsubscribe_info: %{"url" => "https://vendor.example/unsub", "one_click" => false},
        provenance: %{"trust_level" => "verified", "is_bulk_or_automated" => true}
      })

    parent = self()

    capture_plug = fn conn ->
      {:ok, raw, conn} = Plug.Conn.read_body(conn)
      payload = Jason.decode!(raw)

      case conn.request_path do
        "/v1/embeddings" ->
          Plug.Conn.send_resp(conn, 200, Jason.encode!(%{data: [%{embedding: [0.1, 0.2, 0.3]}]}))

        "/v1/chat/completions" ->
          sys = hd(payload["messages"])["content"]
          usr = List.last(payload["messages"])["content"]
          send(parent, {:wrong_cat_prompts, sys, usr})

          # Intentionally have the LLM return `personal` (an excluded category!) to prove clamps rescue into a valid remaining candidate
          resp = %{
            model: "test-wrong-cat",
            choices: [
              %{
                message: %{
                  content:
                    Jason.encode!(%{
                      category_slug: "people",
                      priority: "normal",
                      spam_score: 0.05,
                      reasoning: "Moved out of People into an active digest category."
                    })
                }
              }
            ]
          }

          conn
          |> Plug.Conn.put_resp_content_type("application/json")
          |> Plug.Conn.send_resp(200, Jason.encode!(resp))
      end
    end

    assert {:ok, verdict} =
             Triage.reclassify_wrong_category(user.id, msg,
               excluded_category_slugs: ["personal"],
               body_excerpt: "Full body digest content",
               ai_config: %{
                 base_url: "https://api.openai.com/v1",
                 api_key: "test-key",
                 chat_model: "test-wrong-cat",
                 req_options: [plug: capture_plug]
               }
             )

    assert_receive {:wrong_cat_prompts, sys_prompt, user_prompt}
    refute sys_prompt =~ "- `people` ("
    assert sys_prompt =~ "- `newsletters` ("
    assert user_prompt =~ "User Feedback: Previous Classification Was Wrong (MANDATORY)"
    assert user_prompt =~ "Sorted as People due to trusted contact match"
    assert verdict.category_slug == "newsletters"
  end

  test "on-device apple_foundation_models quarantine guardrails rescue newsletters, deliveries, headers-only, and replies while preserving real threats" do
    {:ok, user} = Accounts.register_user(%{email: "afm-guardrails@cennad.wales", password: "strong-password-123"})
    categories = Mail.list_categories(user.id)

    afm_quarantine = %{
      category_slug: "quarantine",
      priority: "low",
      spam_score: 0.92,
      model_used: "apple_foundation_models",
      reasoning: "The email promotes a sale with links"
    }

    # 1. Retail Black Friday newsletter with List-Unsubscribe (e.wex.co.uk) -> newsletters
    wex =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "enews@e.wex.co.uk", from_domain: "e.wex.co.uk", subject: "Black Friday rolls on"},
        %{
          trust_level: "verified",
          cold_outreach_signals: [],
          unsubscribe: %{"url" => "https://e.wex.co.uk/unsub"}
        },
        %{disguised_links: []},
        afm_quarantine,
        has_body: true
      )

    assert wex.category_slug == "newsletters"
    assert wex.spam_score <= 0.15

    # 2. Caution SendGrid/Klaviyo newsletter (outreach.impact.com / news.ffx.co.uk) -> newsletters
    ffx =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{
          from_address: "deals@news.ffx.co.uk",
          from_domain: "news.ffx.co.uk",
          subject: "These 20 Deals are ALMOST GONE!"
        },
        %{trust_level: "caution", sending_esp: "SendGrid", cold_outreach_signals: [], unsubscribe: %{}},
        %{disguised_links: []},
        afm_quarantine,
        has_body: true
      )

    assert ffx.category_slug == "newsletters"
    assert ffx.spam_score <= 0.15

    # 3. Caution eBay member marketplace message -> transactional
    ebay_msg =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{
          from_address: "nephi0@members.ebay.co.uk",
          from_domain: "members.ebay.co.uk",
          subject: "Re: nephi0 sent a message about Fujifilm Astia"
        },
        %{trust_level: "caution", cold_outreach_signals: ["fake_reply_prefix"], unsubscribe: %{}},
        %{disguised_links: []},
        afm_quarantine,
        has_body: false
      )

    assert ebay_msg.category_slug == "transactional"
    assert ebay_msg.spam_score <= 0.15

    # 4. Amazon delivery notification -> transactional
    amazon =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{
          from_address: "order-update@amazon.co.uk",
          from_domain: "amazon.co.uk",
          subject: "Arriving today: Panasonic CR-P2"
        },
        %{trust_level: "verified", cold_outreach_signals: [], unsubscribe: %{}},
        %{disguised_links: []},
        afm_quarantine,
        has_body: true
      )

    assert amazon.category_slug == "transactional"

    # 5. Unhydrated headers-only email -> rescued out of quarantine
    unhydrated =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "editor@camera-club.example", from_domain: "camera-club.example", subject: "Autumn Exhibition"},
        %{trust_level: "caution", cold_outreach_signals: [], unsubscribe: %{}},
        %{disguised_links: []},
        afm_quarantine,
        has_body: false
      )

    assert unhydrated.category_slug != "quarantine"
    assert unhydrated.spam_score <= 0.15

    # 6. Active thread reply (in_reply_to present) -> personal
    reply =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{
          from_address: "alice@cardiffmorris.org",
          from_domain: "cardiffmorris.org",
          subject: "Re: Call for the AGM",
          in_reply_to: "<abc@cardiffmorris.org>"
        },
        %{trust_level: "verified", cold_outreach_signals: [], unsubscribe: %{}},
        %{disguised_links: []},
        afm_quarantine,
        has_body: true
      )

    assert reply.category_slug == "personal"

    # 7. Genuine hydrated unsolicited cold B2B pitch (no unsub, Google Workspace, high spam score) stays in quarantine
    cold_b2b =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{
          from_address: "alex@patricktechnologies.info",
          from_domain: "patricktechnologies.info",
          subject: "Planning a New Mobile App?"
        },
        %{
          trust_level: "neutral",
          sending_esp: "Google Workspace / Gmail",
          cold_outreach_signals: [],
          unsubscribe: %{}
        },
        %{disguised_links: []},
        afm_quarantine,
        has_body: true
      )

    assert cold_b2b.category_slug == "quarantine"

    # 8. Suspicious spoofed sender stays in quarantine
    suspicious =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "security@paypal-verify.example", from_domain: "paypal-verify.example", subject: "Account Alert"},
        %{trust_level: "suspicious", cold_outreach_signals: [], unsubscribe: %{"url" => "https://x.example/unsub"}},
        %{disguised_links: []},
        afm_quarantine,
        has_body: true
      )

    assert suspicious.category_slug == "quarantine"

    # 9. Sales sequencer ESP stays in quarantine even with high body/domain
    sequencer =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "rep@agency.example", from_domain: "agency.example", subject: "Quick question"},
        %{
          trust_level: "verified",
          sending_esp: "SendGrid",
          cold_outreach_signals: ["sales_sequencer_esp"],
          unsubscribe: %{"url" => "https://agency.example/unsub"}
        },
        %{disguised_links: []},
        afm_quarantine,
        has_body: true
      )

    assert sequencer.category_slug == "quarantine"

    # 10. Explicit Wrong Category exclusion of newsletters & transactional is respected
    excluded =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "enews@e.wex.co.uk", from_domain: "e.wex.co.uk", subject: "Black Friday rolls on"},
        %{
          trust_level: "verified",
          cold_outreach_signals: [],
          unsubscribe: %{"url" => "https://e.wex.co.uk/unsub"}
        },
        %{disguised_links: []},
        afm_quarantine,
        has_body: true,
        excluded_slugs: ["newsletters", "transactional", "personal"]
      )

    assert excluded.category_slug == "quarantine"

    # 11. Stored historical Campaign Monitor newsletter with legacy disguised_links + suspicious trust_level (SPF/DKIM/DMARC pass) rescues cleanly
    adorama_cm =
      Triage.apply_post_llm_clamps(
        user.id,
        categories,
        %{from_address: "yoniy@rdhtdlu.createsend7.com", from_domain: "rdhtdlu.createsend7.com", subject: "New Sigma Contemporary Lenses"},
        %{
          trust_level: "suspicious",
          auth: %{"spf" => "pass", "dkim" => "pass", "dkim_aligned" => true, "dmarc" => "pass"},
          warnings: [
            "Reply-To redirects replies to a different domain (adorama.com)",
            "Link text claims www.adorama.com but points to adorama.cmail19.com"
          ],
          reply_to_mismatch: true,
          cold_outreach_signals: [],
          unsubscribe: %{"url" => "https://createsend7.com/unsub"}
        },
        %{
          disguised_links: [
            %{"visible_domain" => "www.adorama.com", "actual_domain" => "adorama.cmail19.com", "href" => "https://adorama.cmail19.com/t/r-l-123"}
          ]
        },
        afm_quarantine,
        has_body: true
      )

    assert adorama_cm.category_slug == "newsletters"
    assert adorama_cm.spam_score <= 0.15

    # 12. Provenance detects Campaign Monitor (createsend7 / cmail20), Brevo (sp1-brevo.net), and Loops (vialoops.com)
    cm_mime =
      Cennad.MIME.parse(
        "Return-Path: <bounce@cmail20.com>\r\nFrom: Adorama <yoniy@rdhtdlu.createsend7.com>\r\nSubject: Deal\r\n\r\nHi"
      )

    assert Cennad.Provenance.analyze(cm_mime).sending_esp == "Campaign Monitor"

    brevo_mime =
      Cennad.MIME.parse(
        "Return-Path: <bounce@shared.d.sp1-brevo.net>\r\nFrom: DxO <news@dxo.com>\r\nSubject: Deal\r\n\r\nHi"
      )

    assert Cennad.Provenance.analyze(brevo_mime).sending_esp == "Brevo / Sendinblue"

    loops_mime =
      Cennad.MIME.parse(
        "Return-Path: <bounces@vialoops.com>\r\nFrom: Cardboard <hi@usecardboard.com>\r\nSubject: Update\r\n\r\nHi"
      )

    assert Cennad.Provenance.analyze(loops_mime).sending_esp == "Loops"
  end
end
