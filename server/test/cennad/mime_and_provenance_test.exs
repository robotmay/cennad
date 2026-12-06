defmodule Cennad.MimeAndProvenanceTest do
  use ExUnit.Case, async: true

  alias Cennad.{MIME, Provenance}

  describe "Cennad.MIME RFC 5322 + multipart decoder & outbound encoder" do
    test "decodes nested multipart/mixed + alternative, RFC 2047 headers, inline CID, and attachment manifest" do
      tiny_png = <<137, 80, 78, 71, 13, 10, 26, 10>>
      pdf_bytes = "%PDF-1.7-INVOICE-PAYLOAD"

      raw =
        Enum.join(
          [
            "Return-Path: <bounces@cennad.co.uk>",
            "From: =?UTF-8?B?UmhvZGFy?= <rhodri@mail.cennad.co.uk>",
            "To: \"Sian Evans\" <sian@cennad.wales>",
            "Subject: =?ISO-8859-1?Q?Caf=E9_Invoice_#42?=",
            "Message-ID: <msg-42@cennad.co.uk>",
            "References: <root-1@cennad.co.uk> <msg-41@cennad.co.uk>",
            "MIME-Version: 1.0",
            "Content-Type: multipart/mixed; boundary=\"mix-b\"",
            "",
            "--mix-b",
            "Content-Type: multipart/alternative; boundary=\"alt-b\"",
            "",
            "--alt-b",
            "Content-Type: text/plain; charset=utf-8",
            "Content-Transfer-Encoding: quoted-printable",
            "",
            "Shwmae,=0D=0AYour total is =C2=A342.00.",
            "--alt-b",
            "Content-Type: text/html; charset=utf-8",
            "",
            "<html><body><p>Shwmae, total £42.00</p><img src=\"cid:logo@cennad\"></body></html>",
            "--alt-b--",
            "--mix-b",
            "Content-Type: image/png",
            "Content-ID: <logo@cennad>",
            "Content-Transfer-Encoding: base64",
            "",
            Base.encode64(tiny_png),
            "--mix-b",
            "Content-Type: application/pdf; name=\"invoice-42.pdf\"",
            "Content-Disposition: attachment; filename=\"invoice-42.pdf\"",
            "Content-Transfer-Encoding: base64",
            "",
            Base.encode64(pdf_bytes),
            "--mix-b--",
            ""
          ],
          "\r\n"
        )

      parsed = MIME.parse(raw)

      assert parsed.envelope.from_name == "Rhodar"
      assert parsed.envelope.from_address == "rhodri@mail.cennad.co.uk"
      assert parsed.envelope.subject == "Café Invoice #42"
      assert parsed.envelope.thread_key == "<root-1@cennad.co.uk>"
      assert parsed.text_plain =~ "Your total is £42.00."
      assert parsed.html_raw =~ "cid:logo@cennad"
      assert Map.has_key?(parsed.inline_cids, "logo@cennad")

      # Exact IMAP section ID for the 3rd part of multipart/mixed is "3", and raw bytes are omitted by default
      assert [
               %{
                 part_id: "3",
                 filename: "invoice-42.pdf",
                 content_type: "application/pdf",
                 size_bytes: 24
               } = att
             ] =
               parsed.attachments

      refute Map.has_key?(att, :bytes)
    end

    test "encodes outbound multipart messages with attachments and round-trips cleanly" do
      {:ok, raw, msg_id} =
        MIME.encode_outbound(%{
          from_name: "Cennad Test",
          from_address: "alex@cennad.example",
          to: ["peer@example.com"],
          cc: ["cc@example.com"],
          subject: "Diolch yn fawr — test",
          text_body: "Plain body text",
          html_body: "<p>HTML body text</p>",
          in_reply_to: "<orig@example.com>",
          references: ["<orig@example.com>"],
          attachments: [
            %{filename: "notes.txt", content_type: "text/plain", bytes: "Attachment hello"}
          ]
        })

      assert msg_id =~ "@cennad.example>"
      reparsed = MIME.parse(raw, include_attachment_bytes: true)

      assert reparsed.envelope.subject == "Diolch yn fawr — test"
      assert reparsed.envelope.in_reply_to == "<orig@example.com>"
      assert reparsed.text_plain == "Plain body text"
      assert reparsed.html_raw == "<p>HTML body text</p>"
      assert [%{filename: "notes.txt", bytes: "Attachment hello"}] = reparsed.attachments
    end

    test "parses IMAP INTERNALDATE and RFC 2822 Date headers with timezone offsets into exact UTC DateTime" do
      assert MIME.parse_email_datetime("15-Aug-2025 09:41:22 +0100", nil) ==
               ~U[2025-08-15 08:41:22Z]

      assert MIME.parse_email_datetime(nil, "Fri, 14 Nov 2025 18:05:11 -0500 (EST)") ==
               ~U[2025-11-14 23:05:11Z]

      assert MIME.parse_email_datetime(nil, "2 Mar 2026 07:15 GMT") ==
               ~U[2026-03-02 07:15:00Z]
    end
  end

  describe "Cennad.Provenance True-Origin header forensics" do
    test "verifies aligned DKIM/SPF/DMARC across multi-part TLDs and parses RFC 8058 one-click unsubscribe" do
      raw =
        Enum.join(
          [
            "Return-Path: <bounce@mailer.cennad.co.uk>",
            "Received: from mx1.fastmail.com (mx1.fastmail.com [103.168.172.1]) by imap.local",
            "Received: from smtp.cennad.co.uk (smtp.cennad.co.uk [93.184.216.34]) by mx1.fastmail.com",
            "Authentication-Results: mx1.fastmail.com; spf=pass smtp.mailfrom=mailer.cennad.co.uk; dkim=pass header.d=cennad.co.uk; dmarc=pass",
            "From: Cennad Dispatch <news@sub.cennad.co.uk>",
            "To: sian@cennad.wales",
            "Subject: Monthly Digest",
            "List-Unsubscribe: <mailto:unsub@cennad.co.uk>, <https://cennad.co.uk/unsub/abc>",
            "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
            "",
            "Digest body"
          ],
          "\r\n"
        )

      prov = raw |> MIME.parse() |> Provenance.analyze()

      assert prov.trust_level == "verified"
      assert prov.from_org_domain == "cennad.co.uk"
      assert prov.auth.dkim_aligned == true
      assert prov.return_path_aligned == true
      assert prov.warnings == []
      assert prov.relays == ["smtp.cennad.co.uk", "mx1.fastmail.com"]

      assert prov.unsubscribe == %{
               url: "https://cennad.co.uk/unsub/abc",
               mailto: "mailto:unsub@cennad.co.uk",
               one_click: true
             }
    end

    test "flags cold-outreach sequencer signatures, fake Re: subjects, and Reply-To domain mismatches" do
      raw =
        Enum.join(
          [
            "Return-Path: <bounce@apollo.io>",
            "Authentication-Results: mx.local; spf=pass; dkim=pass header.d=try-devscale.io; dmarc=pass",
            "From: \"Jake - Senior iOS Dev\" <jake@try-devscale.io>",
            "Reply-To: <sales-intake@offshore-agency.biz>",
            "To: alex@cennad.example",
            "Subject: Re: quick question about your iOS app",
            "X-Mailer: Apollo",
            "",
            "Hi, we noticed your app in the App Store and have 15 React Native devs ready!"
          ],
          "\r\n"
        )

      prov = raw |> MIME.parse() |> Provenance.analyze()

      assert prov.trust_level == "caution"
      assert prov.sending_esp == "Apollo"
      assert prov.reply_to_mismatch == true
      assert "fake_reply_prefix" in prov.cold_outreach_signals
      assert "sales_sequencer_esp" in prov.cold_outreach_signals
      assert Enum.any?(prov.warnings, &(&1 =~ "Reply-To redirects"))
      assert Enum.any?(prov.warnings, &(&1 =~ "Re:/Fwd:"))
    end

    test "marks spoofed display names and known-contact impersonation as suspicious" do
      raw =
        Enum.join(
          [
            "Authentication-Results: mx.local; spf=softfail; dkim=none; dmarc=fail",
            "From: \"support@apple.com\" <scammer@gmail.com>",
            "To: alex@cennad.example",
            "Subject: Urgent Apple ID Notice",
            "",
            "Click immediately"
          ],
          "\r\n"
        )

      prov = raw |> MIME.parse() |> Provenance.analyze()
      assert prov.trust_level == "suspicious"
      assert Enum.any?(prov.warnings, &(&1 =~ "disguised email address"))

      impersonation_raw =
        "Authentication-Results: mx.local; spf=pass; dkim=pass header.d=randomhost.com; dmarc=pass\r\n" <>
          "From: \"Alice Jones\" <ceo-fraud@randomhost.com>\r\nSubject: Gift cards\r\n\r\nBuy cards"

      known = %{"alice jones" => MapSet.new(["alice@trustedcompany.wales"])}

      imp_prov =
        impersonation_raw |> MIME.parse() |> Provenance.analyze(known_contacts_by_name: known)

      assert imp_prov.trust_level == "suspicious"
      assert Enum.any?(imp_prov.warnings, &(&1 =~ "matches a known contact"))
    end

    test "allows authenticated privacy relays (Apple Hide My Email, Firefox Relay) to include real sender in display name without false-positive suspicion" do
      apple_relay_raw =
        Enum.join(
          [
            "Return-Path: <bounce@privaterelay.appleid.com>",
            "Authentication-Results: mx.local; spf=pass; dkim=pass header.d=privaterelay.appleid.com; dmarc=pass",
            "From: \"alerts@vendor.example (replies_at_relay_firefox_com)\" <abc123@privaterelay.appleid.com>",
            "To: alex@cennad.example",
            "Subject: Security Alert",
            "",
            "Your login succeeded."
          ],
          "\r\n"
        )

      apple_prov = apple_relay_raw |> MIME.parse() |> Provenance.analyze()
      assert apple_prov.trust_level == "verified"
      refute Enum.any?(apple_prov.warnings, &(&1 =~ "disguised email address"))

      firefox_relay_raw =
        Enum.join(
          [
            "Return-Path: <bounces@mozmail.com>",
            "Authentication-Results: mx.local; spf=pass; dkim=pass header.d=mozmail.com; dmarc=pass",
            "From: \"Billing <billing@service.example> via Relay\" <mask123@mozmail.com>",
            "To: alex@cennad.example",
            "Subject: Security code",
            "",
            "Code: 123456"
          ],
          "\r\n"
        )

      firefox_prov = firefox_relay_raw |> MIME.parse() |> Provenance.analyze()
      assert firefox_prov.trust_level == "verified"
      refute Enum.any?(firefox_prov.warnings, &(&1 =~ "disguised email address"))

      spoofed_relay_raw =
        Enum.join(
          [
            "Authentication-Results: mx.local; spf=fail; dkim=fail header.d=privaterelay.appleid.com; dmarc=fail",
            "From: \"security@apple.com\" <fake@privaterelay.appleid.com>",
            "To: alex@cennad.example",
            "Subject: Urgent Security Notice",
            "",
            "Verify your password."
          ],
          "\r\n"
        )

      spoofed_prov = spoofed_relay_raw |> MIME.parse() |> Provenance.analyze()
      assert spoofed_prov.trust_level == "suspicious"
      assert Enum.any?(spoofed_prov.warnings, &(&1 =~ "disguised email address"))
    end

    test "embeds inline cid images even when filename is present and decodes base64 IMAP part fetches" do
      tiny_png = <<137, 80, 78, 71, 13, 10, 26, 10>>

      raw =
        Enum.join(
          [
            "From: Studio <hello@cennad.wales>",
            "To: sian@cennad.wales",
            "Subject: Inline proof",
            "MIME-Version: 1.0",
            "Content-Type: multipart/related; boundary=\"rel-1\"",
            "",
            "--rel-1",
            "Content-Type: text/html; charset=utf-8",
            "",
            "<p>See proof: <img src=\"cid:proof_01\"></p>",
            "--rel-1",
            "Content-Type: image/png; name=\"proof.png\"",
            "Content-Disposition: inline; filename=\"proof.png\"",
            "Content-ID: <proof_01>",
            "Content-Transfer-Encoding: base64",
            "",
            Base.encode64(tiny_png),
            "--rel-1--"
          ],
          "\r\n"
        )

      parsed = MIME.parse(raw)
      assert Map.has_key?(parsed.inline_cids, "proof_01")
      assert parsed.inline_cids["proof_01"] == "data:image/png;base64," <> Base.encode64(tiny_png)

      raw_part_b64 = Base.encode64("PDF-BINARY-BYTES") <> "\r\n"
      part_mime_hdr = "Content-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n"
      assert MIME.decode_fetched_part(raw_part_b64, part_mime_hdr, nil) == "PDF-BINARY-BYTES"

      long_html_only =
        "From: Shop <shop@example.com>\r\nTo: alex@cennad.example\r\nSubject: <b>Order &amp; Receipt</b>\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" <>
          "<html><head><title>Template</title><style>.x{color:red}</style><!--[if mso]><style>.mso{width:600px}</style><![endif]--><style>.second{margin:0}</style></head><body><p>" <>
          String.duplicate("Full paragraph text without 200-char truncation. ", 12) <>
          "</p><p>Final footer line.</p></body></html>"

      parsed_html_only = MIME.parse(long_html_only)
      assert parsed_html_only.envelope.subject == "Order & Receipt"
      assert String.length(parsed_html_only.text_plain) > 500
      assert parsed_html_only.text_plain =~ "Final footer line."
      refute parsed_html_only.text_plain =~ ".x{color:red}"
      refute parsed_html_only.text_plain =~ ".second{margin:0}"
      refute parsed_html_only.envelope.preview =~ ".second"
      refute parsed_html_only.envelope.preview =~ "{"
    end
  end
end
