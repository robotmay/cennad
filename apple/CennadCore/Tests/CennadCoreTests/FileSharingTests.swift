import Foundation
import Testing
@testable import CennadCore

private final class FileShareMockURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: (@Sendable (URLRequest, Data) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        let bodyData = Self.readBody(from: request)
        do {
            let (response, data) = try handler(request, bodyData)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}

    private static func readBody(from request: URLRequest) -> Data {
        if let direct = request.httpBody {
            return direct
        }
        guard let stream = request.httpBodyStream else {
            return Data()
        }
        stream.open()
        defer { stream.close() }
        var collected = Data()
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count > 0 {
                collected.append(buffer, count: count)
            } else {
                break
            }
        }
        return collected
    }
}

@Suite("Mail Drop Large File Sharing Models, Staging, and Streaming S3 Client Suite", .serialized)
struct FileSharingTests {
    private func makeMockSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [FileShareMockURLProtocol.self]
        return URLSession(configuration: cfg)
    }

    private func jsonHTTP(_ url: URL, status: Int = 200, obj: Any, headers: [String: String] = [:]) -> (HTTPURLResponse, Data) {
        let data = try! JSONSerialization.data(withJSONObject: obj)
        var allHeaders = ["Content-Type": "application/json"]
        for (k, v) in headers { allHeaders[k] = v }
        let resp = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: allHeaders)!
        return (resp, data)
    }

    @Test("BootstrapResponse file_sharing, SendEmailPayload, and DraftAttachment backwards-compatible Codable")
    func codableBackwardsCompatibility() throws {
        let bootJSON = """
        {
          "user": {"id": "u1", "email": "alex@cennad.example", "sync_seq": 5},
          "categories": [],
          "accounts": [],
          "file_sharing": {
            "enabled": true,
            "threshold_bytes": 15728640,
            "max_file_bytes": 2147483648,
            "part_size_bytes": 16777216,
            "default_ttl_days": 30
          }
        }
        """
        let boot = try JSONDecoder().decode(BootstrapResponse.self, from: Data(bootJSON.utf8))
        #expect(boot.fileSharing?.enabled == true)
        #expect(boot.fileSharing?.thresholdBytes == 15_728_640)
        #expect(boot.fileSharing?.maxFileBytes == 2_147_483_648)
        #expect(boot.fileSharing?.partSizeBytes == 16_777_216)
        #expect(boot.fileSharing?.defaultTtlDays == 30)

        let legacySendJSON = """
        {
          "account_id": "acc-1",
          "to": ["alice@example.com"],
          "cc": [],
          "bcc": [],
          "subject": "Legacy",
          "text_body": "Hi",
          "references": [],
          "attachments": []
        }
        """
        let legacySend = try JSONDecoder().decode(CennadAPIClient.SendEmailPayload.self, from: Data(legacySendJSON.utf8))
        #expect(legacySend.sharedAttachmentIds.isEmpty)

        let newSend = CennadAPIClient.SendEmailPayload(
            accountId: "acc-1",
            to: ["alice@example.com"],
            subject: "Large file",
            textBody: "See link",
            sharedAttachmentIds: ["share-uuid-1", "share-uuid-2"]
        )
        let encoded = try JSONEncoder().encode(newSend)
        let obj = try JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        #expect((obj?["shared_attachment_ids"] as? [String]) == ["share-uuid-1", "share-uuid-2"])

        let legacyDraftAttJSON = """
        {
          "id": "\(UUID().uuidString)",
          "filename": "doc.pdf",
          "contentType": "application/pdf",
          "localPath": "/tmp/doc.pdf",
          "sizeBytes": 1234
        }
        """
        let legacyAtt = try JSONDecoder().decode(DraftAttachment.self, from: Data(legacyDraftAttJSON.utf8))
        #expect(legacyAtt.isCloudShare == false)
    }

    @Test("MailStore stageDraftAttachment copies without RAM loading, preserves isCloudShare, and cleans up on delete")
    func storeDraftStagingAndCleanup() throws {
        let store = try MailStore()
        try store.bindToUser("user-fs-stage")

        let tmpFile = FileManager.default.temporaryDirectory.appendingPathComponent("big-sample-\(UUID().uuidString).bin")
        let sampleData = Data(repeating: 0xAB, count: 64 * 1024)
        try sampleData.write(to: tmpFile)
        defer { try? FileManager.default.removeItem(at: tmpFile) }

        let draftId = UUID()
        let staged = try store.stageDraftAttachment(draftId: draftId, sourceURL: tmpFile, isCloudShare: true)
        #expect(staged.isCloudShare == true)
        #expect(staged.sizeBytes == sampleData.count)
        #expect(FileManager.default.fileExists(atPath: staged.localPath))

        let draft = ComposeDraft(
            id: draftId,
            toRecipients: ["alice@example.com"],
            subject: "Big File Draft",
            bodyText: "Attached.",
            attachments: [staged]
        )
        try store.saveLocalDraft(draft)
        let loaded = try store.listLocalDrafts()
        #expect(loaded.count == 1)
        #expect(loaded[0].attachments.first?.isCloudShare == true)

        try store.deleteLocalDraft(id: draftId)
        #expect(try store.listLocalDrafts().isEmpty)
        #expect(!FileManager.default.fileExists(atPath: staged.localPath))
    }

    @Test("CennadAPIClient uploadFileShare handles single PUT, chunked multipart + presign_parts, and abort on error")
    func apiClientSingleMultipartAndAbort() async throws {
        final class UploadState: @unchecked Sendable {
            private let lock = NSLock()
            var mode: String = "single"
            var failPart2: Bool = false
            var s3UploadedBytes: [Data] = []
            var completeParts: [[String: Any]] = []
            var abortCalled: Bool = false
            var presignBatchCalled: Bool = false
            var progressValues: [Double] = []

            func reset(mode: String, failPart2: Bool = false) {
                lock.lock()
                defer { lock.unlock() }
                self.mode = mode
                self.failPart2 = failPart2
                s3UploadedBytes = []
                completeParts = []
                abortCalled = false
                presignBatchCalled = false
                progressValues = []
            }

            func recordProgress(_ p: Double) {
                lock.lock()
                defer { lock.unlock() }
                progressValues.append(p)
            }
        }

        let state = UploadState()
        FileShareMockURLProtocol.handler = { req, body in
            let url = req.url!
            let path = url.path

            if path == "/api/v1/file_shares/init" {
                let isMultipart = (state.mode == "multipart")
                let payload: [String: Any] = [
                    "share": [
                        "id": "share-1",
                        "token": "tok-abc",
                        "filename": "clip.mov",
                        "content_type": "video/quicktime",
                        "size_bytes": isMultipart ? 11 : 5_000,
                        "status": "uploading",
                        "download_count": 0,
                        "share_url": "https://cennad.wales/d/tok-abc",
                        "download_url": "https://cennad.wales/d/tok-abc/download",
                        "expires_at": "2027-01-08T10:00:00Z"
                    ],
                    "upload_mode": state.mode,
                    "upload_url": isMultipart ? NSNull() : "https://s3.example.test/bucket/single-obj?X-Amz-Signature=1",
                    "part_size_bytes": isMultipart ? 4 : 1024,
                    "total_parts": isMultipart ? 3 : 1,
                    "part_urls": isMultipart ? [
                        ["part_number": 1, "url": "https://s3.example.test/bucket/mp?partNumber=1"],
                        ["part_number": 2, "url": "https://s3.example.test/bucket/mp?partNumber=2"]
                    ] : []
                ]
                return jsonHTTP(url, obj: payload)
            }

            if path == "/api/v1/file_shares/share-1/presign_parts" {
                state.presignBatchCalled = true
                return jsonHTTP(url, obj: [
                    "part_urls": [
                        ["part_number": 3, "url": "https://s3.example.test/bucket/mp?partNumber=3"]
                    ]
                ])
            }

            if path == "/bucket/single-obj" && req.httpMethod == "PUT" {
                state.s3UploadedBytes.append(body)
                let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["ETag": "\"single-etag\""])!
                return (resp, Data())
            }

            if path == "/bucket/mp" && req.httpMethod == "PUT" {
                let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
                let partStr = comps?.queryItems?.first(where: { $0.name == "partNumber" })?.value ?? "0"
                if partStr == "2" && state.failPart2 {
                    let resp = HTTPURLResponse(url: url, statusCode: 400, httpVersion: "HTTP/1.1", headerFields: nil)!
                    return (resp, Data("bad part".utf8))
                }
                state.s3UploadedBytes.append(body)
                let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["ETag": "\"etag-\(partStr)\""])!
                return (resp, Data())
            }

            if path == "/api/v1/file_shares/share-1/complete" {
                if let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                   let parts = obj["parts"] as? [[String: Any]] {
                    state.completeParts = parts
                }
                return jsonHTTP(url, obj: [
                    "share": [
                        "id": "share-1",
                        "token": "tok-abc",
                        "filename": "clip.mov",
                        "content_type": "video/quicktime",
                        "size_bytes": state.mode == "multipart" ? 11 : 5_000,
                        "status": "ready",
                        "download_count": 0,
                        "share_url": "https://cennad.wales/d/tok-abc",
                        "download_url": "https://cennad.wales/d/tok-abc/download",
                        "expires_at": "2027-01-08T10:00:00Z"
                    ]
                ])
            }

            if path == "/api/v1/file_shares/share-1/abort" {
                state.abortCalled = true
                return (HTTPURLResponse(url: url, statusCode: 204, httpVersion: "HTTP/1.1", headerFields: nil)!, Data())
            }

            return jsonHTTP(url, status: 404, obj: ["error": "unexpected_route"])
        }
        defer { FileShareMockURLProtocol.handler = nil }

        let client = CennadAPIClient(baseURL: URL(string: "https://cennad.wales")!, session: makeMockSession())

        // 1. Single-PUT upload
        let singleURL = FileManager.default.temporaryDirectory.appendingPathComponent("single-\(UUID().uuidString).bin")
        let singleData = Data(repeating: 0x33, count: 5_000)
        try singleData.write(to: singleURL)
        defer { try? FileManager.default.removeItem(at: singleURL) }

        state.reset(mode: "single")
        let singleShare = try await client.uploadFileShare(
            token: "tok-auth",
            fileURL: singleURL,
            filename: "clip.mov",
            contentType: "video/quicktime",
            progressHandler: { state.recordProgress($0) }
        )
        #expect(singleShare.status == "ready")
        #expect(singleShare.shareURL == "https://cennad.wales/d/tok-abc")
        #expect(state.s3UploadedBytes.count == 1)
        #expect(state.s3UploadedBytes[0].count == 5_000)
        #expect(state.progressValues.last == 1.0)

        // 2. Chunked multipart upload with secondary presign_parts call
        let mpURL = FileManager.default.temporaryDirectory.appendingPathComponent("mp-\(UUID().uuidString).bin")
        let mpData = Data("0123456789A".utf8) // 11 bytes -> 4 + 4 + 3 = 3 parts
        try mpData.write(to: mpURL)
        defer { try? FileManager.default.removeItem(at: mpURL) }

        state.reset(mode: "multipart")
        let mpShare = try await client.uploadFileShare(
            token: "tok-auth",
            fileURL: mpURL,
            filename: "clip.mov",
            contentType: "video/quicktime",
            progressHandler: { state.recordProgress($0) }
        )
        #expect(mpShare.status == "ready")
        #expect(state.presignBatchCalled == true)
        #expect(state.s3UploadedBytes.map(\.count) == [4, 4, 3])
        #expect(state.completeParts.count == 3)
        #expect((state.completeParts[2]["etag"] as? String) == "etag-3")
        #expect(state.progressValues.last == 1.0)

        // 3. Failure on part 2 aborts upload session cleanly
        state.reset(mode: "multipart", failPart2: true)
        await #expect(throws: Error.self) {
            _ = try await client.uploadFileShare(
                token: "tok-auth",
                fileURL: mpURL,
                filename: "clip.mov",
                contentType: "video/quicktime"
            )
        }
        #expect(state.abortCalled == true)
    }
}
