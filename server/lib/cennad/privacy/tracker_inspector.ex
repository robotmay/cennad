defmodule Cennad.Privacy.TrackerInspector do
  @moduledoc """
  DOM-level HTML sanitizer, spy-pixel / CSS-beacon stripper, click-wrapper unwrapper,
  and disguised-link phishing detector.

  Executes strictly in memory on raw MIME HTML so client devices only ever receive
  tracker-free, XSS-sanitized HTML with remote content images neutralized behind
  user-bound blind proxy tokens.
  """

  alias Cennad.Provenance
  alias Cennad.Privacy.ImageProxy

  @allowed_tags MapSet.new([
                  "html",
                  "head",
                  "body",
                  "div",
                  "span",
                  "p",
                  "br",
                  "hr",
                  "a",
                  "img",
                  "table",
                  "thead",
                  "tbody",
                  "tfoot",
                  "tr",
                  "td",
                  "th",
                  "caption",
                  "colgroup",
                  "col",
                  "ul",
                  "ol",
                  "li",
                  "dl",
                  "dt",
                  "dd",
                  "h1",
                  "h2",
                  "h3",
                  "h4",
                  "h5",
                  "h6",
                  "blockquote",
                  "pre",
                  "code",
                  "b",
                  "strong",
                  "i",
                  "em",
                  "u",
                  "s",
                  "del",
                  "ins",
                  "sub",
                  "sup",
                  "small",
                  "mark",
                  "abbr",
                  "time",
                  "section",
                  "article",
                  "header",
                  "footer",
                  "main",
                  "nav",
                  "aside",
                  "figure",
                  "figcaption",
                  "details",
                  "summary",
                  "center",
                  "font",
                  "style"
                ])

  @tracking_params MapSet.new([
                     "utm_source",
                     "utm_medium",
                     "utm_campaign",
                     "utm_term",
                     "utm_content",
                     "utm_id",
                     "_hsenc",
                     "_hsmi",
                     "mc_eid",
                     "mc_cid",
                     "mkt_tok",
                     "vero_id",
                     "vero_conv",
                     "gclid",
                     "fbclid",
                     "msclkid",
                     "oly_enc_id",
                     "oly_anon_id",
                     "rb_clickid",
                     "wickedid",
                     "igshid"
                   ])

  @tracker_vendors [
    {"Mailtrack", ["mailtrack.io", "mltrk.io"]},
    {"Apollo", ["apollo.io", "apollohq.com", "apollographql-track"]},
    {"Instantly", ["instantly.ai", "instantlymail"]},
    {"Lemlist", ["lemlist.com", "lemwarm.com"]},
    {"Smartlead", ["smartlead.ai"]},
    {"Superhuman", ["superhuman.com", "r.superhuman.com"]},
    {"Yesware", ["yesware.com", "t.yesware.com"]},
    {"Mixmax", ["mixmax.com", "track.mixmax.com"]},
    {"HubSpot", ["sidekickopen", "hs-analytics.net", "hubspotlinks.com", "hscta.net"]},
    {"Outreach", ["outreach.io"]},
    {"Salesloft", ["salesloft.com", "sdr.salesloft.com"]},
    {"Streak", ["mailfoogae.appspot.com", "streak.com"]},
    {"SendGrid", ["sendgrid.net", "ct.sendgrid.net", "u1", "/wf/open"]},
    {"Mailgun", ["mailgun.org", "mailgun.net", "/e/o/"]},
    {"Amazon SES", ["awstrack.me"]},
    {"Postmark", ["pstmrk.it"]},
    {"Mailchimp", ["list-manage.com", "mp1.list-manage", "/track/open.php", "/track/click"]},
    {"Klaviyo", ["klaviyomail.com", "trk.klaviyomail.com"]},
    {"Customer.io", ["customeriomail.com", "e.customeriomail.com"]},
    {"ConvertKit", ["convertkit-mail", "ck.page"]},
    {"Substack", ["substack.com/redirect", "eotrx.substackcdn.com"]},
    {"Litmus", ["emltrk.com"]}
  ]

  @click_wrapper_hosts [
    "awstrack.me",
    "pstmrk.it",
    "list-manage.com",
    "sendgrid.net",
    "hubspotlinks.com",
    "customeriomail.com",
    "klaviyomail.com",
    "yesware.com",
    "mixmax.com",
    "apollo.io",
    "instantly.ai",
    "lemlist.com",
    "smartlead.ai",
    "urldefense.proofpoint.com",
    "safelinks.protection.outlook.com"
  ]

  @benign_esp_click_tracker_domains ~w(
    sendgrid.net
    vialoops.com
    loops.so
    awstrack.me
    pstmrk.it
    list-manage.com
    mandrillapp.com
    klaviyomail.com
    customeriomail.com
    hubspotlinks.com
    hscta.net
    mailgun.org
    mailgun.net
    sendibtd.com
    sibmail.com
    sendibm1.com
    ck.page
    rs6.net
    constantcontact.com
    mjt.lu
    mailjet.com
    sparkpostmail.com
    substack.com
    beehiiv.com
    braze.com
    exacttarget.com
    pardot.com
    mktoweb.com
    sailthru.com
    iterable.com
    safelinks.protection.outlook.com
    urldefense.proofpoint.com
    urldefense.com
    mimecastprotect.com
  )

  @tracking_subdomain_prefixes ~w(
    clicks. click. link. links. track. trk. go. t. r. email. mail. em. e.
  )

  @known_shortener_domains MapSet.new(~w(aka.ms prf.hn bit.ly youtu.be t.co amzn.to goo.gl))

  @doc """
  Inspects and sanitizes `html_raw` for `user_id`, returning clean HTML alongside
  structured tracker detections and disguised-link warnings.
  """
  @spec inspect_and_sanitize(String.t() | nil, keyword()) :: map()
  def inspect_and_sanitize(nil, _opts) do
    empty_result(nil)
  end

  def inspect_and_sanitize("", _opts) do
    empty_result("")
  end

  def inspect_and_sanitize(html_raw, opts) when is_binary(html_raw) do
    user_id = Keyword.get(opts, :user_id)
    sender_domain = (Keyword.get(opts, :sender_domain) || "unknown") |> String.downcase()
    inline_cids = Keyword.get(opts, :inline_cids, %{})
    provenance = Keyword.get(opts, :provenance)

    case Floki.parse_document(html_raw) do
      {:ok, dom} ->
        acc = %{
          user_id: user_id,
          sender_domain: sender_domain,
          inline_cids: inline_cids,
          provenance: provenance,
          detections: [],
          disguised_links: [],
          remote_image_count: 0,
          blocked_beacon_count: 0,
          unwrapped_link_count: 0,
          stripped_param_count: 0
        }

        {clean_dom, final_acc} = sanitize_nodes(dom, acc)
        html_sanitized = Floki.raw_html(clean_dom)

        %{
          html_sanitized: html_sanitized,
          remote_image_count: final_acc.remote_image_count,
          blocked_beacon_count: final_acc.blocked_beacon_count,
          unwrapped_link_count: final_acc.unwrapped_link_count,
          stripped_param_count: final_acc.stripped_param_count,
          disguised_links: Enum.reverse(final_acc.disguised_links),
          detections: Enum.reverse(final_acc.detections) |> Enum.uniq()
        }

      _ ->
        empty_result("")
    end
  end

  defp empty_result(val) do
    %{
      html_sanitized: val,
      remote_image_count: 0,
      blocked_beacon_count: 0,
      unwrapped_link_count: 0,
      stripped_param_count: 0,
      disguised_links: [],
      detections: []
    }
  end

  defp sanitize_nodes(nodes, acc) when is_list(nodes) do
    Enum.flat_map_reduce(nodes, acc, fn node, cur_acc ->
      case sanitize_node(node, cur_acc) do
        {:drop, next_acc} -> {[], next_acc}
        {:keep, clean_node, next_acc} -> {[clean_node], next_acc}
      end
    end)
  end

  defp sanitize_node({:comment, _}, acc), do: {:drop, acc}
  defp sanitize_node({:pi, _, _}, acc), do: {:drop, acc}
  defp sanitize_node(text, acc) when is_binary(text), do: {:keep, text, acc}

  defp sanitize_node({tag, attrs, children}, acc) when is_binary(tag) do
    lower_tag = String.downcase(tag)

    cond do
      lower_tag == "link" ->
        # External stylesheets leak recipient IP and enable CSS beacons
        acc = maybe_record_external_link_beacon(attrs, acc)
        {:drop, acc}

      not MapSet.member?(@allowed_tags, lower_tag) ->
        # Strict allowlist: drops <script>, <iframe>, <svg>, <math>, <picture>, <form>, <meta>, <base>, etc.
        {:drop, acc}

      lower_tag == "style" ->
        raw_css = Floki.text({tag, attrs, children})
        {clean_css, acc} = sanitize_css(raw_css, acc)
        {:keep, {"style", [], [clean_css]}, acc}

      lower_tag == "img" ->
        handle_img_tag(attrs, acc)

      lower_tag == "a" ->
        {clean_children, acc} = sanitize_nodes(children, acc)
        handle_anchor_tag(attrs, clean_children, acc)

      true ->
        {clean_attrs, acc} = sanitize_common_attrs(attrs, acc)
        {clean_children, acc} = sanitize_nodes(children, acc)
        {:keep, {lower_tag, clean_attrs, clean_children}, acc}
    end
  end

  defp sanitize_node(_other, acc), do: {:drop, acc}

  defp handle_img_tag(attrs, acc) do
    src = get_attr(attrs, "src") || ""
    trimmed_src = String.trim(src)
    lower_src = String.downcase(trimmed_src)

    cond do
      trimmed_src == "" ->
        {:drop, acc}

      String.starts_with?(lower_src, "cid:") ->
        cid_key = String.slice(trimmed_src, 4..-1//1)

        case Map.get(acc.inline_cids, cid_key) do
          data_uri when is_binary(data_uri) ->
            {clean_attrs, acc} =
              attrs
              |> reject_attrs(["src", "srcset"])
              |> sanitize_common_attrs(acc)

            {:keep, {"img", [{"src", data_uri} | clean_attrs], []}, acc}

          nil ->
            {:drop, acc}
        end

      String.starts_with?(lower_src, "data:image/") and
          not String.starts_with?(lower_src, "data:image/svg") ->
        {clean_attrs, acc} = attrs |> reject_attrs(["srcset"]) |> sanitize_common_attrs(acc)
        {:keep, {"img", clean_attrs, []}, acc}

      String.starts_with?(lower_src, "http://") or String.starts_with?(lower_src, "https://") ->
        case classify_remote_image(trimmed_src, attrs) do
          {:spy_pixel, vendor, tracker_domain} ->
            acc =
              acc
              |> add_detection(tracker_domain, vendor, "open_pixel")
              |> Map.update!(:blocked_beacon_count, &(&1 + 1))

            {:drop, acc}

          :content_image ->
            {clean_attrs, acc} =
              attrs
              |> reject_attrs(["src", "srcset", "loading"])
              |> sanitize_common_attrs(acc)

            proxy_attrs =
              if is_binary(acc.user_id) and String.starts_with?(lower_src, "https://") do
                token = ImageProxy.sign_url(acc.user_id, trimmed_src)

                [
                  {"data-cennad-remote-url", trimmed_src},
                  {"data-cennad-proxy-token", token}
                ]
              else
                [{"data-cennad-remote-url", trimmed_src}]
              end

            acc = Map.update!(acc, :remote_image_count, &(&1 + 1))
            {:keep, {"img", proxy_attrs ++ clean_attrs, []}, acc}
        end

      true ->
        {:drop, acc}
    end
  end

  defp classify_remote_image(url, attrs) do
    uri = URI.parse(url)
    host = (uri.host || "unknown") |> String.downcase()

    cond do
      vendor = match_tracker_vendor(url, host) ->
        {:spy_pixel, vendor, host}

      tiny_or_hidden_img?(attrs) ->
        {:spy_pixel, "Custom Spy Pixel", host}

      heuristic_beacon_path?(uri) ->
        {:spy_pixel, "Custom Spy Pixel", host}

      true ->
        :content_image
    end
  end

  defp tiny_or_hidden_img?(attrs) do
    w = parse_dim(get_attr(attrs, "width"))
    h = parse_dim(get_attr(attrs, "height"))
    style = (get_attr(attrs, "style") || "") |> String.downcase()

    dim_tiny? = (not is_nil(w) and w <= 2) or (not is_nil(h) and h <= 2)

    style_hidden? =
      Regex.match?(~r/display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|\z)/, style) or
        Regex.match?(~r/(?:^|;|\s)(?:width|height)\s*:\s*[01](?:px)?(?:\s|;|\z)/, style)

    dim_tiny? or style_hidden?
  end

  defp parse_dim(nil), do: nil

  defp parse_dim(raw) do
    case Integer.parse(String.trim(raw)) do
      {n, unit} when unit in ["", "px"] -> n
      _ -> nil
    end
  end

  defp heuristic_beacon_path?(%URI{path: path, query: query}) do
    p = (path || "") |> String.downcase()
    q = query || ""

    Regex.match?(
      ~r/(?:\/open\/|\/pixel|\/beacon|\/trk\/|\/track\/open|open\.gif|pixel\.gif|1x1)/,
      p
    ) or
      (String.ends_with?(p, ".gif") and byte_size(q) >= 24)
  end

  defp handle_anchor_tag(attrs, clean_children, acc) do
    {other_attrs, acc} =
      attrs
      |> reject_attrs(["href", "ping", "target", "rel"])
      |> sanitize_common_attrs(acc)

    raw_href = (get_attr(attrs, "href") || "") |> String.trim()

    cond do
      raw_href == "" ->
        {:keep, {"a", other_attrs, clean_children}, acc}

      dangerous_scheme?(raw_href) ->
        {:keep, {"span", other_attrs, clean_children}, acc}

      String.starts_with?(String.downcase(raw_href), ["http://", "https://"]) ->
        {clean_href, acc} = unwrap_and_clean_url(raw_href, acc)
        visible_text = Floki.text({"a", [], clean_children}) |> String.trim()
        acc = check_disguised_link(visible_text, clean_href, acc)

        safe_attrs =
          [
            {"href", clean_href},
            {"rel", "noopener noreferrer"}
            | other_attrs
          ]

        {:keep, {"a", safe_attrs, clean_children}, acc}

      String.starts_with?(String.downcase(raw_href), "mailto:") ->
        {:keep, {"a", [{"href", raw_href} | other_attrs], clean_children}, acc}

      true ->
        {:keep, {"a", other_attrs, clean_children}, acc}
    end
  end

  defp unwrap_and_clean_url(raw_url, acc) do
    uri = URI.parse(raw_url)
    host = (uri.host || "") |> String.downcase()

    {unwrapped_url, acc} =
      case statically_unwrap_redirect(raw_url, uri, host) do
        {:unwrapped, dest_url, vendor} ->
          next_acc =
            acc
            |> add_detection(host, vendor, "click_wrapper")
            |> Map.update!(:unwrapped_link_count, &(&1 + 1))

          {dest_url, next_acc}

        :none ->
          {raw_url, acc}
      end

    strip_tracking_params(unwrapped_url, acc)
  end

  defp statically_unwrap_redirect(raw_url, %URI{path: path, query: query}, host) do
    cond do
      # Amazon SES / awstrack.me format: https://.../L0/https:%2F%2Fdest.example%2F.../1/...
      String.contains?(host, "awstrack.me") and is_binary(path) ->
        case Regex.run(~r/\/L0\/(https?(?:%3A|:)%2F%2F[^\/]+)/i, path) do
          [_, encoded] ->
            dest = URI.decode(encoded)
            if valid_http_url?(dest), do: {:unwrapped, dest, "Amazon SES"}, else: :none

          nil ->
            :none
        end

      host in ["www.google.com", "google.com"] and path == "/url" and is_binary(query) ->
        params = URI.decode_query(query)

        candidate =
          Enum.find_value(["q", "url"], fn k ->
            case Map.get(params, k) do
              val when is_binary(val) -> if valid_http_url?(val), do: val, else: nil
              _ -> nil
            end
          end)

        if candidate do
          {:unwrapped, candidate, "Google Redirect"}
        else
          :none
        end

      Enum.any?(@click_wrapper_hosts, &String.contains?(host, &1)) and is_binary(query) ->
        params = URI.decode_query(query)

        candidate =
          Enum.find_value(["url", "u", "target", "dest", "destination", "redirect", "r"], fn k ->
            case Map.get(params, k) do
              val when is_binary(val) -> if valid_http_url?(val), do: val, else: nil
              _ -> nil
            end
          end)

        if candidate do
          vendor = match_tracker_vendor(raw_url, host) || "Click Wrapper"
          {:unwrapped, candidate, vendor}
        else
          :none
        end

      true ->
        :none
    end
  end

  defp strip_tracking_params(url, acc) do
    case URI.parse(url) do
      %URI{query: query, host: host} = uri when is_binary(query) and query != "" ->
        pairs = URI.query_decoder(query) |> Enum.to_list()

        {kept, dropped} =
          Enum.split_with(pairs, fn {k, _v} ->
            lower_k = String.downcase(k)

            not (MapSet.member?(@tracking_params, lower_k) or String.starts_with?(lower_k, "utm_"))
          end)

        if dropped == [] do
          {url, acc}
        else
          new_query = if kept == [], do: nil, else: URI.encode_query(kept)
          clean_url = URI.to_string(%{uri | query: new_query})
          tracker_dom = String.downcase(host || acc.sender_domain)

          next_acc =
            acc
            |> add_detection(tracker_dom, "URL Tracking Parameters", "tracking_param")
            |> Map.update!(:stripped_param_count, &(&1 + length(dropped)))

          {clean_url, next_acc}
        end

      _ ->
        {url, acc}
    end
  end

  defp check_disguised_link(visible_text, actual_href, acc) do
    case Regex.run(~r/\Ahttps?:\/\/([a-z0-9.-]+\.[a-z]{2,})(?:\/|\z|\s)/i, visible_text) do
      [_, claimed_host] ->
        actual_host = (URI.parse(actual_href).host || "") |> String.downcase()
        claimed_org = Provenance.organizational_domain(claimed_host)
        actual_org = Provenance.organizational_domain(actual_host)

        if claimed_org != "" and actual_org != "" and claimed_org != actual_org do
          warning = %{
            visible_domain: String.downcase(claimed_host),
            actual_domain: actual_host,
            href: actual_href
          }

          if benign_disguised_link?(warning, acc.sender_domain, Map.get(acc, :provenance)) do
            if benign_esp_click_tracker_host?(actual_host) do
              vendor = match_tracker_vendor(actual_href, actual_host) || "ESP Click Tracker"
              add_detection(acc, actual_host, vendor, "click_wrapper")
            else
              acc
            end
          else
            %{acc | disguised_links: [warning | acc.disguised_links]}
          end
        else
          acc
        end

      nil ->
        acc
    end
  end

  @doc """
  Returns true when `host` belongs to a recognized newsletter/transactional ESP click-tracking
  or enterprise link-rewriting domain (excluding cold-outreach sales sequencers and arbitrary hosts).
  """
  @spec benign_esp_click_tracker_host?(String.t() | nil) :: boolean()
  def benign_esp_click_tracker_host?(host) when is_binary(host) do
    clean = host |> String.trim() |> String.downcase()

    clean != "" and
      (Enum.any?(@benign_esp_click_tracker_domains, fn dom ->
         clean == dom or String.ends_with?(clean, "." <> dom)
       end) or
         Regex.match?(~r/(?:^|\.)(?:cmail\d+|createsend\d*)\.com\z/i, clean) or
         Regex.match?(~r/(?:^|\.)(?:[a-z0-9-]+\.)?(?:sp\d+-)?brevo\.net\z/i, clean) or
         Regex.match?(~r/(?:^|\.)(?:convertkit-mail\d*|kit-mail\d*)\.com\z/i, clean))
  end

  def benign_esp_click_tracker_host?(_), do: false

  @doc """
  Returns true when a claimed-vs-actual link domain mismatch is an expected click-tracking or
  shortener redirect rather than a phishing disguise. Always returns false when email authentication
  failed.
  """
  @spec benign_disguised_link?(map(), String.t() | nil, map() | nil) :: boolean()
  def benign_disguised_link?(warning, sender_domain, provenance \\ nil) when is_map(warning) do
    auth = provenance_auth_map(provenance)
    dmarc = auth_field(auth, :dmarc)
    spf = auth_field(auth, :spf)
    dkim = auth_field(auth, :dkim)

    auth_failed? = dmarc == "fail" or spf == "fail" or dkim == "fail"
    auth_passed? = not auth_failed? and (dmarc == "pass" or dkim == "pass" or spf == "pass")

    if auth_failed? do
      false
    else
      actual_host =
        (map_field(warning, :actual_domain) ||
           URI.parse(map_field(warning, :href) || "").host || "")
        |> String.trim()
        |> String.downcase()

      visible_host = (map_field(warning, :visible_domain) || "") |> String.trim() |> String.downcase()
      claimed_org = Provenance.organizational_domain(visible_host)
      actual_org = Provenance.organizational_domain(actual_host)
      sender_org = Provenance.organizational_domain((sender_domain || "") |> String.trim() |> String.downcase())

      benign_esp_click_tracker_host?(actual_host) or
        (auth_passed? and sender_org != "" and actual_org == sender_org and
           ((tracking_subdomain_host?(actual_host) and
               (MapSet.member?(@known_shortener_domains, claimed_org) or claimed_org == sender_org)) or
              (sender_org == "google.com" and actual_host == "business.google.com")))
    end
  end

  defp tracking_subdomain_host?(host) when is_binary(host) do
    Enum.any?(@tracking_subdomain_prefixes, &String.starts_with?(host, &1))
  end

  defp provenance_auth_map(prov) when is_map(prov) do
    Map.get(prov, :auth) || Map.get(prov, "auth") || %{}
  end

  defp provenance_auth_map(_), do: %{}

  defp auth_field(auth, key) when is_map(auth) do
    val = Map.get(auth, key) || Map.get(auth, Atom.to_string(key))
    val && val |> to_string() |> String.downcase()
  end

  defp map_field(map, key) when is_map(map) do
    Map.get(map, key) || Map.get(map, Atom.to_string(key))
  end

  @doc """
  Filters benign ESP click-tracker entries out of a stored `provenance` map and downgrades
  legacy `"suspicious"` flags when disguised-link false positives were the sole suspicious signal
  (and authentication did not fail).
  """
  @spec reconcile_stored_provenance(map() | nil, String.t() | nil) :: %{
          provenance: map(),
          disguised_links: [map()],
          changed?: boolean()
        }
  def reconcile_stored_provenance(provenance, sender_domain) when is_map(provenance) do
    raw_disguised = List.wrap(map_field(provenance, :disguised_links) || [])

    filtered_disguised =
      Enum.reject(raw_disguised, &benign_disguised_link?(&1, sender_domain, provenance))

    auth = provenance_auth_map(provenance)
    dmarc = auth_field(auth, :dmarc)
    spf = auth_field(auth, :spf)
    dkim = auth_field(auth, :dkim)
    dkim_aligned? = map_field(auth, :dkim_aligned) == true

    auth_failed? = dmarc == "fail" or spf == "fail" or dkim == "fail"
    old_trust = map_field(provenance, :trust_level)
    raw_warnings = List.wrap(map_field(provenance, :warnings) || [])

    removed_disguised =
      Enum.filter(raw_disguised, &benign_disguised_link?(&1, sender_domain, provenance))

    removed_prefixes =
      Enum.map(removed_disguised, fn dl ->
        "Link text claims #{map_field(dl, :visible_domain)} but points to #{map_field(dl, :actual_domain)}"
      end)
      |> MapSet.new()

    filtered_warnings = Enum.reject(raw_warnings, &MapSet.member?(removed_prefixes, &1))

    other_suspicious_warning? =
      auth_failed? or
        Enum.any?(filtered_warnings, fn w ->
          is_binary(w) and
            (String.starts_with?(w, "Sender display name contains") or
               String.contains?(w, "matches a known contact but uses an unrecognised address"))
        end)

    cleaned_benign_only? =
      raw_disguised != [] and filtered_disguised == [] and not other_suspicious_warning?

    new_trust =
      if cleaned_benign_only? and old_trust == "suspicious" do
        cold_signals = List.wrap(map_field(provenance, :cold_outreach_signals) || [])
        reply_mismatch? = map_field(provenance, :reply_to_mismatch) == true
        fake_reply? = "fake_reply_prefix" in cold_signals

        cond do
          reply_mismatch? or fake_reply? -> "caution"
          dmarc == "pass" or (dkim_aligned? and spf == "pass") -> "verified"
          true -> "caution"
        end
      else
        old_trust
      end

    changed? =
      cleaned_benign_only? and
        (length(filtered_disguised) != length(raw_disguised) or new_trust != old_trust or
           length(filtered_warnings) != length(raw_warnings))

    updated_prov =
      if changed? do
        provenance
        |> put_preserving_key_style(:disguised_links, filtered_disguised)
        |> put_preserving_key_style(:warnings, filtered_warnings)
        |> put_preserving_key_style(:trust_level, new_trust)
      else
        provenance
      end

    %{
      provenance: updated_prov,
      disguised_links: filtered_disguised,
      changed?: changed?
    }
  end

  def reconcile_stored_provenance(provenance, _sender_domain) do
    %{provenance: provenance || %{}, disguised_links: [], changed?: false}
  end

  defp put_preserving_key_style(map, atom_key, value) do
    str_key = Atom.to_string(atom_key)

    cond do
      Map.has_key?(map, str_key) -> Map.put(map, str_key, value)
      Map.has_key?(map, atom_key) -> Map.put(map, atom_key, value)
      Enum.any?(Map.keys(map), &is_binary/1) -> Map.put(map, str_key, value)
      true -> Map.put(map, atom_key, value)
    end
  end

  @allowed_common_attrs MapSet.new([
                          "id",
                          "class",
                          "title",
                          "dir",
                          "lang",
                          "align",
                          "valign",
                          "width",
                          "height",
                          "border",
                          "cellpadding",
                          "cellspacing",
                          "colspan",
                          "rowspan",
                          "bgcolor",
                          "color",
                          "face",
                          "size",
                          "alt",
                          "href",
                          "target",
                          "rel",
                          "style",
                          "role",
                          "aria-label",
                          "aria-hidden",
                          "start",
                          "type",
                          "summary",
                          "scope",
                          "headers",
                          "abbr"
                        ])

  defp sanitize_common_attrs(attrs, acc) do
    Enum.flat_map_reduce(attrs, acc, fn {name, val}, cur_acc ->
      lower_name = String.downcase(String.trim(name))

      cond do
        lower_name == "style" ->
          {clean_css, next_acc} = sanitize_css(val, cur_acc)

          if String.trim(clean_css) == "",
            do: {[], next_acc},
            else: {[{"style", clean_css}], next_acc}

        lower_name == "background" ->
          next_acc = record_css_or_bg_url(val, cur_acc)
          {[], next_acc}

        not MapSet.member?(@allowed_common_attrs, lower_name) ->
          {[], cur_acc}

        lower_name in ["href", "src"] and dangerous_scheme?(val) ->
          {[], cur_acc}

        true ->
          {[{lower_name, val}], cur_acc}
      end
    end)
  end

  defp sanitize_css(css, acc) when is_binary(css) do
    # Strip CSS comments and backslash escapes iteratively so `\75rl(...)` or nested `@im/**/port`
    # cannot evade inspection or reassemble after single-pass replacement.
    normalized_css =
      css
      |> strip_css_comments_fixpoint(5)
      |> String.replace("\\", "")

    # Detect any remote url(...), image-set(...), or @import beacons before stripping them
    urls =
      Regex.scan(~r/url\(\s*['"]?(https?:\/\/[^'")\s]+)['"]?\s*\)/i, normalized_css)
      |> Enum.map(fn [_, u] -> u end)

    image_set_urls =
      Regex.scan(
        ~r/(?:-webkit-)?image-set\([^)]*['"](https?:\/\/[^'")\s]+)['"]/i,
        normalized_css
      )
      |> Enum.map(fn [_, u] -> u end)

    imports =
      Regex.scan(~r/@import\s+(?:url\()?['"]?(https?:\/\/[^'");\s]+)['"]?\)?/i, normalized_css)
      |> Enum.map(fn [_, u] -> u end)

    acc =
      Enum.reduce(urls ++ image_set_urls ++ imports, acc, fn remote_url, cur ->
        record_css_or_bg_url(remote_url, cur)
      end)

    clean =
      normalized_css
      |> strip_css_imports_fixpoint(5)
      |> String.replace(~r/(?:-webkit-)?image-set\s*\([^)]*\)/i, "none")
      |> String.replace(~r/url\(\s*['"]?(?!data:image\/(?:png|jpeg|gif|webp))[^)]*\)/i, "none")
      |> String.replace(~r/expression\s*\([^)]*\)/i, "none")
      |> String.replace(~r/position\s*\:\s*fixed/i, "position: static")
      |> String.replace(["<", ">"], "")

    {clean, acc}
  end

  defp strip_css_comments_fixpoint(css, 0), do: css

  defp strip_css_comments_fixpoint(css, steps_left) do
    next = String.replace(css, ~r/\/\*[\s\S]*?\*\//, "")
    if next == css, do: css, else: strip_css_comments_fixpoint(next, steps_left - 1)
  end

  defp strip_css_imports_fixpoint(css, 0), do: css

  defp strip_css_imports_fixpoint(css, steps_left) do
    next = String.replace(css, ~r/@import[^;]*;?/i, "")
    if next == css, do: css, else: strip_css_imports_fixpoint(next, steps_left - 1)
  end

  defp record_css_or_bg_url(raw_url, acc) do
    trimmed = String.trim(raw_url)

    if String.starts_with?(String.downcase(trimmed), ["http://", "https://"]) do
      host = (URI.parse(trimmed).host || "unknown") |> String.downcase()
      vendor = match_tracker_vendor(trimmed, host) || "CSS External Beacon"

      acc
      |> add_detection(host, vendor, "css_beacon")
      |> Map.update!(:blocked_beacon_count, &(&1 + 1))
    else
      acc
    end
  end

  defp maybe_record_external_link_beacon(attrs, acc) do
    href = (get_attr(attrs, "href") || "") |> String.trim()

    if String.starts_with?(String.downcase(href), ["http://", "https://"]) do
      record_css_or_bg_url(href, acc)
    else
      acc
    end
  end

  defp match_tracker_vendor(url, host) do
    haystack = String.downcase(host <> " " <> url)

    Enum.find_value(@tracker_vendors, fn {vendor, needles} ->
      if Enum.any?(needles, &String.contains?(haystack, &1)), do: vendor, else: nil
    end)
  end

  defp add_detection(acc, tracker_domain, vendor, kind) do
    det = %{
      sender_domain: acc.sender_domain,
      tracker_domain: tracker_domain,
      vendor: vendor,
      kind: kind
    }

    %{acc | detections: [det | acc.detections]}
  end

  defp dangerous_scheme?(val) when is_binary(val) do
    cleaned = val |> String.replace(~r/[\s\x00-\x1F]+/, "") |> String.downcase()

    String.starts_with?(cleaned, ["javascript:", "vbscript:", "data:text/html", "file:"])
  end

  defp valid_http_url?(str) do
    case URI.parse(str) do
      %URI{scheme: s, host: h} when s in ["http", "https"] and is_binary(h) and h != "" -> true
      _ -> false
    end
  end

  defp get_attr(attrs, target) do
    Enum.find_value(attrs, fn {k, v} ->
      if String.downcase(k) == target, do: v, else: nil
    end)
  end

  defp reject_attrs(attrs, forbidden) do
    set = MapSet.new(forbidden)
    Enum.reject(attrs, fn {k, _} -> MapSet.member?(set, String.downcase(k)) end)
  end
end
