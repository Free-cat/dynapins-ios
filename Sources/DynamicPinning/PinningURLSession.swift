import Foundation

/// A URLSession wrapper that automatically retries failed requests with fresh pins
/// when the leaf pin did not match the stored **Pinset**.
///
/// This enables seamless certificate rotation without app restart.
///
/// **How it works**:
/// 1. URLSession delegate validates certificates against SPKI pins
/// 2. On a pin-policy denial the delegate records a one-shot signal for the host
/// 3. This session consumes that signal, refreshes pins and retries once
/// 4. A user-cancelled request (`-999`) has no signal and is passed through unchanged
@available(iOS 14.0, macOS 10.15, *)
public class PinningURLSession {
    
    private let underlyingSession: URLSession
    private let pinFailureSignal: ((String) -> Bool)?
    private let queue = DispatchQueue(label: "com.dynapins.pinningsession", attributes: .concurrent)
    
    /// Track if we've already done a pin refresh for this request
    /// to prevent infinite retry loops (max 1 retry per request)
    private var retriedRequests = Set<String>()
    
    /// Pin refresh handler (injectable for testing)
    internal var pinRefreshHandler: ((@escaping (Int, Int) -> Void) -> Void)?
    
    init(session: URLSession, pinFailureSignal: ((String) -> Bool)? = nil) {
        self.underlyingSession = session
        self.pinFailureSignal = pinFailureSignal
        self.pinRefreshHandler = nil
    }
    
    /// Creates a smart data task that automatically retries with fresh pins on a pin mismatch
    public func dataTask(with url: URL, completionHandler: @escaping (Data?, URLResponse?, Error?) -> Void) -> URLSessionDataTask {
        return dataTask(with: URLRequest(url: url), completionHandler: completionHandler)
    }
    
    /// Async/await convenience over the pinning data task.
    @available(iOS 15.0, macOS 12.0, *)
    public func data(from url: URL) async throws -> (Data, URLResponse) {
        return try await withCheckedThrowingContinuation { continuation in
            let task = dataTask(with: url) { data, response, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let data, let response {
                    continuation.resume(returning: (data, response))
                } else {
                    continuation.resume(throwing: URLError(.badServerResponse))
                }
            }
            task.resume()
        }
    }

    /// Creates a smart data task that automatically retries with fresh pins on a pin mismatch
    public func dataTask(with request: URLRequest, completionHandler: @escaping (Data?, URLResponse?, Error?) -> Void) -> URLSessionDataTask {
        let requestID = requestIdentifier(for: request)
        
        return underlyingSession.dataTask(with: request) { [weak self] data, response, error in
            guard let self = self else {
                completionHandler(data, response, error)
                return
            }
            
            // A pin-policy denial cancels the authentication challenge, which surfaces as
            // NSURLErrorCancelled. The delegate's one-shot signal distinguishes that from a
            // user cancel, which must never trigger a refresh.
            if let error = error as NSError?,
               error.domain == NSURLErrorDomain,
               error.code == NSURLErrorCancelled,
               let host = request.url?.host {

                let isPinFailure = self.pinFailureSignal?(host) ?? false

                if isPinFailure && !self.hasRetried(requestID) {
                    NSLog("[DynamicPinning] 🔄 Leaf pin mismatch, refreshing pins and retrying...")
                    
                    // Mark as retried to prevent loops
                    self.markAsRetried(requestID)
                    
                    // Refresh pins and retry
                    let refreshHandler = self.pinRefreshHandler ?? { completion in
                        DynamicPinning.refreshPins(completion: completion)
                    }
                    
                    refreshHandler { successCount, _ in
                        guard successCount > 0 else {
                            NSLog("[DynamicPinning] ❌ Pin refresh failed, cannot retry")
                            completionHandler(data, response, error)
                            return
                        }
                        
                        NSLog("[DynamicPinning] 🔄 Retrying request with fresh pins...")
                        
                        // After pins are refreshed, retry the request
                        let retryTask = self.underlyingSession.dataTask(
                            with: request
                        ) { retryData, retryResponse, retryError in
                            if let retryError = retryError {
                                NSLog("[DynamicPinning] ❌ Retry failed: \(retryError.localizedDescription)")
                            } else {
                                NSLog("[DynamicPinning] ✅ Retry succeeded with fresh pins")
                            }
                            completionHandler(retryData, retryResponse, retryError)
                        }
                        retryTask.resume()
                    }
                    return
                }
            }
            
            // Not a pin failure or already retried - pass through
            completionHandler(data, response, error)
        }
    }
    
    /// Generate a unique identifier for a request
    private func requestIdentifier(for request: URLRequest) -> String {
        let urlString = request.url?.absoluteString ?? ""
        let method = request.httpMethod ?? "GET"
        return "\(method):\(urlString)"
    }
    
    /// Check if we've already retried this request
    private func hasRetried(_ requestID: String) -> Bool {
        return queue.sync { retriedRequests.contains(requestID) }
    }
    
    /// Mark a request as retried
    private func markAsRetried(_ requestID: String) {
        queue.async(flags: .barrier) { [weak self] in
            guard let self = self else { return }
            // Bound the tracking set so it cannot grow without limit in a long-lived app.
            if self.retriedRequests.count >= 1024 {
                self.retriedRequests.removeAll()
            }
            self.retriedRequests.insert(requestID)
        }
    }
    
    /// Reset retry tracking (useful for testing)
    internal func resetRetryTracking() {
        queue.async(flags: .barrier) { [weak self] in
            self?.retriedRequests.removeAll()
        }
    }
}
