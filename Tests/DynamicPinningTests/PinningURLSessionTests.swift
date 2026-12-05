@testable import DynamicPinning
import XCTest

/// Tests for PinningURLSession retry logic.
@available(iOS 14.0, macOS 10.15, *)
final class PinningURLSessionTests: XCTestCase {
    
    override func setUp() {
        super.setUp()
        #if DEBUG
        DynamicPinning.resetForTesting()
        #endif
    }
    
    override func tearDown() {
        #if DEBUG
        DynamicPinning.resetForTesting()
        #endif
        super.tearDown()
    }

    // MARK: - Helpers

    private func makeMockSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockRetryURLProtocol.self]
        return URLSession(configuration: config)
    }
    
    // MARK: - Retry Logic Tests

    func testPinMismatchRefreshesOnceAndRetries() {
        // Given - first attempt fails with the cancellation URLSession uses for a pin denial
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { request in
            requestCount += 1

            if requestCount == 1 {
                throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
            }

            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (response, "{\"success\":true}".data(using: .utf8)!)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in true }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        // When
        let expectation = self.expectation(description: "Request completed")
        var finalError: Error?
        var finalData: Data?

        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { data, _, error in
            finalData = data
            finalError = error
            expectation.fulfill()
        }.resume()

        wait(for: [expectation], timeout: 5.0)

        // Then
        XCTAssertNil(finalError, "Final error should be nil after a successful retry")
        XCTAssertNotNil(finalData, "Should have data after retry")
        XCTAssertEqual(requestCount, 2, "Should make exactly 2 requests (original + 1 retry)")
        XCTAssertEqual(refreshCount, 1, "A pin mismatch must refresh exactly once")
    }

    func testUserCancellationDoesNotRefresh() {
        // Given - a -999 that is not a pin-policy denial
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { _ in
            requestCount += 1
            throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in false }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        // When
        let expectation = self.expectation(description: "Request completed")
        var finalError: Error?

        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, error in
            finalError = error
            expectation.fulfill()
        }.resume()

        wait(for: [expectation], timeout: 2.0)

        // Then - user cancel must not refresh or retry, and -999 must reach the caller
        XCTAssertEqual(requestCount, 1, "User-cancelled requests must not be retried")
        XCTAssertEqual(refreshCount, 0, "User-cancelled requests must not refresh pins")
        XCTAssertEqual((finalError as NSError?)?.code, NSURLErrorCancelled, "The -999 signal must still be surfaced")
    }

    func testNoPinFailureSignalDoesNotRefresh() {
        // A session without a delegate signal (e.g. constructed directly) must not retry on -999.
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { _ in
            requestCount += 1
            throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
        }

        let pinningSession = PinningURLSession(session: makeMockSession())

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        let expectation = self.expectation(description: "Request completed")
        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, _ in
            expectation.fulfill()
        }.resume()

        wait(for: [expectation], timeout: 2.0)

        XCTAssertEqual(requestCount, 1)
        XCTAssertEqual(refreshCount, 0)
    }
    
    func testNoRetryOnNonSSLError() {
        // Given - Mock URLSession with a non-cancellation network error
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { _ in
            requestCount += 1
            throw NSError(domain: NSURLErrorDomain, code: NSURLErrorNotConnectedToInternet, userInfo: nil)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in true }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        // When
        let expectation = self.expectation(description: "Request completed")
        var finalError: Error?

        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, error in
            finalError = error
            expectation.fulfill()
        }.resume()

        wait(for: [expectation], timeout: 2.0)

        // Then - Should NOT retry
        XCTAssertNotNil(finalError, "Should have error")
        XCTAssertEqual(requestCount, 1, "Should have made only 1 request (no retry for non-SSL errors)")
        XCTAssertEqual(refreshCount, 0)
        XCTAssertEqual((finalError as NSError?)?.code, NSURLErrorNotConnectedToInternet)
    }
    
    func testNoDoubleRetry() {
        // Given - Mock to fail twice with a pin denial
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { _ in
            requestCount += 1
            throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in true }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        // When
        let expectation = self.expectation(description: "Request completed")
        var finalError: Error?

        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, error in
            finalError = error
            expectation.fulfill()
        }.resume()

        wait(for: [expectation], timeout: 5.0)

        // Then - Should retry only once (max 2 attempts total)
        XCTAssertNotNil(finalError, "Should have error after retry also fails")
        XCTAssertEqual(requestCount, 2, "Should have made exactly 2 requests (original + 1 retry, no infinite loop)")
        XCTAssertEqual(refreshCount, 1, "Should refresh at most once per request")
    }
    
    func testSuccessfulRequestDoesNotTriggerRetry() {
        // Given - Mock to always succeed
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { request in
            requestCount += 1
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: nil
            )!
            return (response, "{\"success\":true}".data(using: .utf8)!)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in true }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        // When
        let expectation = self.expectation(description: "Request completed")
        var finalError: Error?

        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, error in
            finalError = error
            expectation.fulfill()
        }.resume()

        wait(for: [expectation], timeout: 2.0)

        // Then - Should NOT retry
        XCTAssertNil(finalError, "Should not have error")
        XCTAssertEqual(requestCount, 1, "Should have made only 1 request (no retry on success)")
        XCTAssertEqual(refreshCount, 0)
    }
    
    func testRetryOnlyIfPinRefreshSucceeds() {
        // Given - Mock to fail with a pin denial
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { _ in
            requestCount += 1
            throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in true }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(0, 1) // 0 successes, 1 failure
        }

        // When
        let expectation = self.expectation(description: "Request completed")
        var finalError: Error?

        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, error in
            finalError = error
            expectation.fulfill()
        }.resume()

        wait(for: [expectation], timeout: 2.0)

        // Then - Should NOT retry if pin refresh failed
        XCTAssertNotNil(finalError, "Should have error")
        XCTAssertEqual(requestCount, 1, "Should have made only 1 request (no retry when pin refresh fails)")
        XCTAssertEqual(refreshCount, 1)
    }
    
    func testRetryResetsForDifferentRequests() {
        // Given - Mock setup for two different URLs
        var request1Count = 0
        var request2Count = 0
        
        MockRetryURLProtocol.requestHandler = { request in
            if request.url?.path.contains("/api1") == true {
                request1Count += 1
                if request1Count == 1 {
                    throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
                }
                let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (response, "API1 success".data(using: .utf8)!)
            }

            request2Count += 1
            if request2Count == 1 {
                throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
            }
            let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (response, "API2 success".data(using: .utf8)!)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in true }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        // When - Make two different requests
        let expectation1 = self.expectation(description: "Request 1 completed")
        let expectation2 = self.expectation(description: "Request 2 completed")

        pinningSession.dataTask(with: URL(string: "https://test.com/api1")!) { _, _, error in
            XCTAssertNil(error, "Request 1 should succeed after retry")
            expectation1.fulfill()
        }.resume()

        pinningSession.dataTask(with: URL(string: "https://test.com/api2")!) { _, _, error in
            XCTAssertNil(error, "Request 2 should succeed after retry")
            expectation2.fulfill()
        }.resume()

        // Then - Both should retry successfully
        wait(for: [expectation1, expectation2], timeout: 5.0)

        XCTAssertEqual(request1Count, 2, "Request 1 should have retried")
        XCTAssertEqual(request2Count, 2, "Request 2 should have retried (retry tracking is per-request)")
        XCTAssertEqual(refreshCount, 2, "Each mismatched request refreshes once")
    }
    
    func testResetRetryTracking() {
        // Given - Mock to fail twice with a pin denial
        var requestCount = 0
        MockRetryURLProtocol.requestHandler = { request in
            requestCount += 1
            if requestCount <= 2 {
                throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled, userInfo: nil)
            }
            let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (response, "success".data(using: .utf8)!)
        }

        let pinningSession = PinningURLSession(
            session: makeMockSession(),
            pinFailureSignal: { _ in true }
        )

        var refreshCount = 0
        pinningSession.pinRefreshHandler = { completion in
            refreshCount += 1
            completion(1, 0)
        }

        // When - Make first request (will fail twice)
        let expectation1 = self.expectation(description: "First request")
        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, error in
            XCTAssertNotNil(error, "Should fail after max retries")
            expectation1.fulfill()
        }.resume()

        wait(for: [expectation1], timeout: 3.0)
        XCTAssertEqual(requestCount, 2, "Should have tried twice")

        // Reset retry tracking
        pinningSession.resetRetryTracking()

        // Make second request to same URL (should be able to retry again)
        let expectation2 = self.expectation(description: "Second request")
        pinningSession.dataTask(with: URL(string: "https://test.com/api")!) { _, _, error in
            XCTAssertNil(error, "Should succeed after reset")
            expectation2.fulfill()
        }.resume()

        // Then
        wait(for: [expectation2], timeout: 3.0)
        XCTAssertEqual(requestCount, 3, "Should have made one more request after reset")
        XCTAssertEqual(refreshCount, 1, "The successful post-reset request does not refresh")
    }
}

// MARK: - Mock URLProtocol for Retry Tests

class MockRetryURLProtocol: URLProtocol {
    static var requestHandler: ((URLRequest) throws -> (HTTPURLResponse, Data))?
    
    override class func canInit(with request: URLRequest) -> Bool {
        return true
    }
    
    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        return request
    }
    
    override func startLoading() {
        guard let handler = MockRetryURLProtocol.requestHandler else {
            fatalError("Handler is unavailable.")
        }
        
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }
    
    override func stopLoading() {
        // Required override
    }
}
