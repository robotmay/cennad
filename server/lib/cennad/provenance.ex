defmodule Cennad.Provenance do
  @moduledoc """
  True-Origin email header forensics engine.

  Inspects raw RFC 5322 headers (`Authentication-Results`, `DKIM-Signature`, `Received`,
  `Return-Path`, `From`, `Sender`, `Reply-To`, `List-Unsubscribe`) to expose cryptographic
  provenance, detect display-name and `Reply-To` spoofing, and fingerprint cold-outreach
  sending infrastructure before AI triage runs.
  """

  @multi_part_tlds MapSet.new([
                     "co.uk",
                     "org.uk",
                     "gov.uk",
                     "ac.uk",
                     "me.uk",
                     "com.au",
                     "co.nz",
                     "co.jp",
                     "com.br"
                   ])

  @esp_signatures [
    {"Apollo", ["apollo.io", "apollohq.com"]},
    {"Instantly", ["instantly.ai", "instantlymail"]},
    {"Smartlead", ["smartlead.ai"]},
    {"Lemlist", ["lemlist.com", "lemwarm"]},
    {"Outreach", ["outreach.io"]},
    {"Salesloft", ["salesloft.com"]},
    {"Yesware", ["yesware.com"]},
    {"Mixmax", ["mixmax.com"]},
    {"HubSpot", ["hubspotemail.net", "hs-send.com", "hubspot.com"]},
    {"SendGrid", ["sendgrid.net", "sendgrid.info"]},
    {"Mailgun", ["mailgun.org", "mailgun.net", "mg."]},
    {"Amazon SES", ["amazonses.com"]},
    {"Postmark", ["mtasv.net", "pstmrk.it"]},
    {"Mailchimp / Mandrill", ["mcsv.net", "mandrillapp.com", "rsgsv.net"]},
    {"Klaviyo", ["klaviyomail.com"]},
    {"Substack", ["substack.com", "mg1.substack.com"]},
    {"Buttondown", ["buttondown.email", "buttondown.com"]},
    {"Brevo / Sendinblue", ["sendinblue.com", "brevo.com", "brevo.net", "sibmail.com", "sendibtd.com"]},
    {"ConvertKit / Kit", ["convertkit.com", "ck.page", "kit.com"]},
    {"Campaign Monitor", ["createsend.com", "createsend7.com", "cmail2.com", "cmail19.com", "cmail20.com"]},
    {"Constant Contact", ["constantcontact.com", "rs6.net"]},
    {"Loops", ["vialoops.com", "loops.so"]},
    {"SparkPost", ["sparkpostmail.com"]},
    {"Customer.io", ["customer.io"]},
    {"Braze", ["braze.com"]},
    {"Salesforce Marketing Cloud", ["exacttarget.com", "sfmc"]},
    {"MailerLite", ["mailerlite.com"]},
    {"Beehiiv", ["beehiiv.com"]},
    {"Ghost", ["ghost.io"]},
    {"Mailjet", ["mailjet.com"]},
    {"Resend", ["resend.dev", "resend.com"]},
    {"Zendesk", ["zendesk.com"]},
    {"Intercom", ["intercom-mail.com"]},
    {"Google Workspace / Gmail", ["google.com", "gmail.com"]},
    {"Fastmail", ["messagingengine.com", "fastmail.com"]},
    {"iCloud Mail", ["icloud.com", "me.com", "apple.com"]},
    {"Microsoft 365", ["outlook.com", "protection.outlook.com"]}
  ]

  @sales_sequencers MapSet.new([
                      "Apollo",
                      "Instantly",
                      "Smartlead",
                      "Lemlist",
                      "Outreach",
                      "Salesloft",
                      "Yesware",
                      "Mixmax"
                    ])

  @trusted_privacy_relay_domains MapSet.new([
                                   "privaterelay.appleid.com",
                                   "mozmail.com",
                                   "relay.firefox.com",
                                   "duck.com",
                                   "simplelogin.co",
                                   "simplelogin.com",
                                   "simplelogin.fr",
                                   "simplelogin.io",
                                   "slmail.me",
                                   "passmail.net",
                                   "passmail.com",
                                   "passinbox.com",
                                   "passfwd.com",
                                   "aleeas.com",
                                   "anonaddy.me",
                                   "anonaddy.com",
                                   "addy.io"
                                 ])

  @doc """
  Computes a structured provenance, authentication, and outreach-fingerprint map
  from a parsed `Cennad.MIME` message.

  Options:
  - `:known_contacts_by_name` — optional `%{"alice jones" => MapSet.new(["alice@real.com"])}`
    map used to flag display-name impersonation of known correspondents.
  """
  @spec analyze(map(), keyword()) :: map()
  def analyze(%{header_map: header_map, envelope: env}, opts \\ []) do
    known_names = Keyword.get(opts, :known_contacts_by_name, %{})

    from_addr = env.from_address || ""
    from_domain = env.from_domain || ""
    from_org = organizational_domain(from_domain)

    return_path = env.return_path
    return_path_domain = extract_domain(return_path)
    return_path_org = organizational_domain(return_path_domain)

    reply_to_addrs = Enum.map(env.reply_to || [], & &1.address)
    reply_to_domains = env.reply_to |> Enum.map(& &1.domain) |> Enum.uniq()

    reply_to_mismatch? =
      reply_to_domains != [] and
        Enum.any?(reply_to_domains, fn d ->
          organizational_domain(d) != from_org and from_org != ""
        end)

    auth = extract_authentication(header_map, from_org)
    relays = extract_received_relays(Map.get(header_map, "received", []))
    sending_esp = detect_sending_esp(header_map, return_path_domain, auth.dkim_domains, relays)
    unsubscribe = extract_unsubscribe(header_map)
    is_bulk_or_automated = bulk_or_automated_headers?(header_map, unsubscribe)

    fake_reply? =
      Regex.match?(~r/^\s*(?:re|fwd|fw)\s*:/i, env.subject || "") and
        is_nil(env.in_reply_to) and (env.references || []) == []

    privacy_relay? = authenticated_privacy_relay?(from_domain, from_org, auth)

    email_in_display_name? =
      if privacy_relay? do
        false
      else
        case env.from_name do
          name when is_binary(name) ->
            case Regex.run(~r/([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/i, name) do
              [_, embedded] -> String.downcase(embedded) != String.downcase(from_addr)
              nil -> false
            end

          _ ->
            false
        end
      end

    impersonates_known_contact? =
      case env.from_name do
        name when is_binary(name) and name != "" ->
          norm_name = name |> String.trim() |> String.downcase()

          case Map.get(known_names, norm_name) do
            %MapSet{} = allowed_addrs ->
              MapSet.size(allowed_addrs) > 0 and not MapSet.member?(allowed_addrs, from_addr)

            _ ->
              false
          end

        _ ->
          false
      end

    return_path_aligned? =
      is_nil(return_path_org) or return_path_org == "" or return_path_org == from_org

    outreach_signals =
      []
      |> maybe_add(fake_reply?, "fake_reply_prefix")
      |> maybe_add(sending_esp in @sales_sequencers, "sales_sequencer_esp")
      |> maybe_add(
        not return_path_aligned? and is_nil(unsubscribe.url) and is_nil(unsubscribe.mailto),
        "unaligned_envelope_without_unsubscribe"
      )
      |> maybe_add(
        has_header?(header_map, "x-campaign-id") or has_header?(header_map, "x-prospect-id"),
        "campaign_tracking_header"
      )

    warnings =
      build_warnings(%{
        auth: auth,
        from_org: from_org,
        reply_to_mismatch?: reply_to_mismatch?,
        reply_to_domains: reply_to_domains,
        email_in_display_name?: email_in_display_name?,
        impersonates_known_contact?: impersonates_known_contact?,
        from_name: env.from_name,
        fake_reply?: fake_reply?
      })

    trust_level =
      compute_trust_level(
        auth,
        reply_to_mismatch?,
        email_in_display_name?,
        impersonates_known_contact?,
        fake_reply?
      )

    %{
      from_name: env.from_name,
      from_address: from_addr,
      from_domain: from_domain,
      from_org_domain: from_org,
      return_path: return_path,
      return_path_domain: return_path_domain,
      return_path_aligned: return_path_aligned?,
      reply_to_addresses: reply_to_addrs,
      reply_to_mismatch: reply_to_mismatch?,
      auth: auth,
      trust_level: trust_level,
      warnings: warnings,
      relays: relays,
      sending_esp: sending_esp,
      is_bulk_or_automated: is_bulk_or_automated,
      cold_outreach_signals: outreach_signals,
      unsubscribe: unsubscribe
    }
  end

  @doc """
  Extracts the registrable organizational domain (e.g. `mail.sub.example.co.uk` -> `example.co.uk`).
  """
  @spec organizational_domain(String.t() | nil) :: String.t()
  def organizational_domain(nil), do: ""
  def organizational_domain(""), do: ""

  def organizational_domain(domain) when is_binary(domain) do
    labels = domain |> String.downcase() |> String.trim(".") |> String.split(".", trim: true)

    case Enum.reverse(labels) do
      [tld, sld, org | _] ->
        suffix2 = "#{sld}.#{tld}"
        if MapSet.member?(@multi_part_tlds, suffix2), do: "#{org}.#{suffix2}", else: suffix2

      [tld, org] ->
        "#{org}.#{tld}"

      [single] ->
        single

      [] ->
        ""
    end
  end

  # Internal forensics helpers

  defp authenticated_privacy_relay?(from_domain, from_org, auth) do
    norm_domain = String.downcase(from_domain || "")

    relay_domain? =
      MapSet.member?(@trusted_privacy_relay_domains, norm_domain) or
        MapSet.member?(@trusted_privacy_relay_domains, from_org || "")

    relay_domain? and auth.dmarc == "pass" and auth.dkim_aligned == true
  end

  defp extract_authentication(header_map, from_org) do
    # Trust ONLY the topmost Authentication-Results header written by the receiving MX
    # so sender-prepended downstream headers cannot forge spf=pass / dmarc=pass!
    primary_auth_header =
      case Map.get(header_map, "authentication-results", []) do
        [topmost | _] ->
          topmost

        val when is_binary(val) ->
          val

        [] ->
          case Map.get(header_map, "arc-authentication-results", []) do
            [topmost_arc | _] -> topmost_arc
            val when is_binary(val) -> val
            [] -> ""
          end
      end

    clauses =
      primary_auth_header
      |> String.split(";")
      |> Enum.drop(1)
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == ""))

    spf = aggregate_mech_verdict(clauses, "spf", from_org)
    dmarc = aggregate_mech_verdict(clauses, "dmarc", from_org)

    {dkim, pass_dkim_domains} = parse_dkim_clauses(clauses, from_org)

    # Never source dkim_domains from unverified raw `DKIM-Signature` headers.
    dkim_domains = Enum.uniq(pass_dkim_domains)

    dkim_aligned? =
      dkim == "pass" and from_org != "" and
        Enum.any?(dkim_domains, &(organizational_domain(&1) == from_org))

    %{
      spf: spf,
      dkim: dkim,
      dkim_domains: dkim_domains,
      dkim_aligned: dkim_aligned?,
      dmarc: dmarc
    }
  end

  defp parse_dkim_clauses(clauses, from_org) do
    dkim_entries =
      Enum.flat_map(clauses, fn clause ->
        case extract_verdict(clause, "dkim") do
          "none" ->
            []

          verdict ->
            domains = extract_dkim_domains_from_clause(clause)
            [%{verdict: verdict, domains: domains}]
        end
      end)

    pass_domains =
      dkim_entries
      |> Enum.filter(&(&1.verdict == "pass"))
      |> Enum.flat_map(& &1.domains)

    any_aligned_pass? =
      from_org != "" and
        Enum.any?(pass_domains, &(organizational_domain(&1) == from_org))

    overall_dkim =
      cond do
        any_aligned_pass? ->
          "pass"

        Enum.any?(dkim_entries, &(&1.verdict == "fail")) ->
          "fail"

        Enum.any?(dkim_entries, &(&1.verdict == "pass")) ->
          "pass"

        first = List.first(dkim_entries) ->
          first.verdict

        true ->
          "none"
      end

    {overall_dkim, pass_domains}
  end

  defp extract_dkim_domains_from_clause(clause) do
    d_domains =
      Regex.scan(~r/\bheader\.d=@?([a-z0-9._-]+)/i, clause)
      |> Enum.map(fn [_, d] -> String.downcase(String.trim_leading(d, "@")) end)

    if d_domains != [] do
      d_domains
    else
      Regex.scan(~r/\bheader\.i=[^\s@;]*@([a-z0-9._-]+)/i, clause)
      |> Enum.map(fn [_, d] -> String.downcase(d) end)
    end
  end

  defp aggregate_mech_verdict(clauses, mech, _from_org) do
    verdicts =
      Enum.flat_map(clauses, fn clause ->
        case extract_verdict(clause, mech) do
          "none" -> []
          v -> [v]
        end
      end)

    cond do
      "fail" in verdicts -> "fail"
      "softfail" in verdicts -> "softfail"
      "pass" in verdicts -> "pass"
      first = List.first(verdicts) -> first
      true -> "none"
    end
  end

  defp extract_verdict(clause, mech) do
    case Regex.run(
           ~r/\b#{mech}=(pass|fail|softfail|neutral|temperror|permerror|none)\b/i,
           clause
         ) do
      [_, v] -> String.downcase(v)
      nil -> "none"
    end
  end

  defp extract_received_relays(received_headers) do
    # `Received` headers appear newest-first; reverse so index 0 is earliest hop
    received_headers
    |> Enum.reverse()
    |> Enum.flat_map(fn line ->
      case Regex.run(~r/\bfrom\s+([a-z0-9.-]+\.[a-z]{2,})/i, line) do
        [_, host] -> [String.downcase(host)]
        nil -> []
      end
    end)
    |> Enum.uniq()
    |> Enum.take(8)
  end

  defp detect_sending_esp(header_map, return_path_domain, dkim_domains, relays) do
    haystack =
      ([
         return_path_domain || "",
         first_val(header_map, "x-mailer"),
         first_val(header_map, "feedback-id"),
         if(has_header?(header_map, "x-sg-eid"), do: "sendgrid.net", else: ""),
         if(has_header?(header_map, "x-ses-outgoing"), do: "amazonses.com", else: "")
       ] ++ dkim_domains ++ relays)
      |> Enum.join(" ")
      |> String.downcase()

    Enum.find_value(@esp_signatures, fn {vendor, patterns} ->
      if Enum.any?(patterns, &String.contains?(haystack, &1)), do: vendor, else: nil
    end) ||
      cond do
        Regex.match?(~r/(?:^|[\s.])(?:cmail\d+|createsend\d*)\.com(?:\s|$)/i, haystack) ->
          "Campaign Monitor"

        Regex.match?(~r/(?:^|[\s.])(?:[a-z0-9-]+\.)?(?:sp\d+-)?brevo\.net(?:\s|$)/i, haystack) ->
          "Brevo / Sendinblue"

        true ->
          nil
      end
  end

  defp extract_unsubscribe(header_map) do
    raw = first_val(header_map, "list-unsubscribe")
    post_raw = first_val(header_map, "list-unsubscribe-post")

    entries =
      Regex.scan(~r/<([^>]+)>/, raw)
      |> Enum.map(fn [_, uri] -> String.trim(uri) end)

    https_url = Enum.find(entries, &String.starts_with?(String.downcase(&1), "https://"))
    mailto_url = Enum.find(entries, &String.starts_with?(String.downcase(&1), "mailto:"))

    one_click? =
      not is_nil(https_url) and
        String.contains?(String.downcase(post_raw), "list-unsubscribe=one-click")

    %{
      url: https_url,
      mailto: mailto_url,
      one_click: one_click?
    }
  end

  defp build_warnings(ctx) do
    []
    |> maybe_add(
      ctx.auth.spf in ["fail", "softfail"] or ctx.auth.dkim == "fail" or ctx.auth.dmarc == "fail",
      "Sender failed cryptographic email authentication (SPF=#{ctx.auth.spf}, DKIM=#{ctx.auth.dkim}, DMARC=#{ctx.auth.dmarc})"
    )
    |> maybe_add(
      ctx.auth.dkim == "pass" and not ctx.auth.dkim_aligned and ctx.auth.dkim_domains != [],
      "DKIM signed by #{Enum.join(ctx.auth.dkim_domains, ", ")} rather than #{ctx.from_org}"
    )
    |> maybe_add(
      ctx.reply_to_mismatch?,
      "Reply-To redirects replies to a different domain (#{Enum.join(ctx.reply_to_domains, ", ")})"
    )
    |> maybe_add(
      ctx.email_in_display_name?,
      "Sender display name contains a disguised email address"
    )
    |> maybe_add(
      ctx.impersonates_known_contact?,
      "Display name '#{ctx.from_name}' matches a known contact but uses an unrecognised address"
    )
    |> maybe_add(
      ctx.fake_reply?,
      "Subject starts with Re:/Fwd: despite having no thread references"
    )
  end

  defp compute_trust_level(auth, reply_to_mismatch?, email_in_name?, impersonates?, fake_reply?) do
    cond do
      auth.dmarc == "fail" or auth.dkim == "fail" or auth.spf == "fail" or email_in_name? or
          impersonates? ->
        "suspicious"

      reply_to_mismatch? or fake_reply? ->
        "caution"

      auth.dmarc == "pass" or (auth.dkim_aligned and auth.spf == "pass") ->
        "verified"

      true ->
        "caution"
    end
  end

  defp extract_domain(nil), do: nil

  defp extract_domain(addr) do
    case String.split(addr, "@") do
      [_, d] -> String.downcase(String.trim(d))
      _ -> nil
    end
  end

  defp first_val(map, key) do
    case Map.get(map, key) do
      [v | _] -> v
      _ -> ""
    end
  end

  @bulk_indicator_headers ~w(
    list-id list-post feedback-id x-auto-response-suppress x-campaign-id
    x-mc-user x-mailgun-sid x-sg-eid x-ses-outgoing x-postmark-message-id
    x-klaviyo-message-id x-hubspot-mid x-brevo-message-id x-mailerlite-id
  )

  defp bulk_or_automated_headers?(header_map, unsubscribe) do
    precedence = first_val(header_map, "precedence") |> String.downcase()
    auto_submitted = first_val(header_map, "auto-submitted") |> String.trim() |> String.downcase()

    Regex.match?(~r/\b(bulk|list|junk|auto[-_]?reply)\b/i, precedence) or
      (auto_submitted != "" and auto_submitted != "no") or
      Enum.any?(@bulk_indicator_headers, &has_header?(header_map, &1)) or
      not is_nil(unsubscribe.url) or
      not is_nil(unsubscribe.mailto)
  end

  defp has_header?(map, key), do: Map.has_key?(map, key)

  defp maybe_add(list, true, item), do: list ++ [item]
  defp maybe_add(list, false, _item), do: list
end
