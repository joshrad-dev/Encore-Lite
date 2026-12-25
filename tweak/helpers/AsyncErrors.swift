// The next(isolation:) of iOS 18 for AsyncThrowingStream and for a throwing task group. They throw the stream's own type of error, which a
// caller expects in memory that it hands over with the call. A function that `throws` without a type returns the error itself and leaves
// that memory as it was, so the caller would take whatever is there for an error, and crash once it is used.
extension AsyncThrowingStream.Iterator {
    @_silgen_name("$sScs8IteratorV4next9isolationxSgScA_pSgYi_tYaq_YKF")
    public mutating func encoreNext(isolation actor: isolated (any Actor)?) async throws(Failure) -> Element? {
        do { return try await next() } catch { throw error as! Failure }
    }
}
extension ThrowingTaskGroup.Iterator {
    @_silgen_name("$sScg8IteratorV4next9isolationxSgScA_pSgYi_tYaq_YKF")
    public mutating func encoreNext(isolation actor: isolated (any Actor)?) async throws(Failure) -> ChildTaskResult? {
        do { return try await next() } catch { throw error as! Failure }
    }
}
