//
//  NFCViewDisplayMessage.swift
//  NFCPassportReader
//
//  Created by Andy Qua on 09/02/2021.
//

import Foundation

@available(iOS 13, macOS 10.15, *)
public enum NFCViewDisplayMessage {
    case requestPresentPassport
    case authenticatingWithPassport(Int)
    case readingDataGroupProgress(DataGroupId, Int)
    case error(NFCPassportReaderError)
    case activeAuthentication
    case successfulRead
}

public typealias PassportReaderDisplayMessageHandler = @Sendable (NFCViewDisplayMessage) -> String?

@available(iOS 13, macOS 10.15, *)
extension NFCViewDisplayMessage {
    public var description: String {
        switch self {
            case .requestPresentPassport:
                return "Hold your iPhone near an NFC enabled passport."
            case .authenticatingWithPassport(let progress):
                return progressMessage("Authenticating", progress: progress)
            case .readingDataGroupProgress(let dataGroup, let progress):
                return progressMessage("Reading \(dataGroup.getName())", progress: progress)
            case .error(let tagError):
                if case NFCPassportReaderError.MoreThanOneTagFound = tagError {
                    return "More than one NFC tag was found. Present only one passport."
                }
                let failure = tagError.privacySafeFailure
                return "\(failure.userMessage) \(failure.recoverySuggestion)"
            case .activeAuthentication:
                return "Authenticating..."
            case .successfulRead:
                return "Passport read successfully."
        }
    }
    
    private func progressMessage(_ title: String, progress: Int) -> String {
        let percent = min(max(progress, 0), 100)
        let filled = percent / 20
        let circles = (0..<5).map { $0 < filled ? "🟢" : "⚪️" }.joined(separator: " ")
        return "\(title)... \(percent)%\n\(circles)"
    }
}
