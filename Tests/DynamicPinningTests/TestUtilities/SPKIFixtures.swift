import Foundation
import Security

/// Certificate fixtures for SPKI and leaf-strict pinning tests.
///
/// The chain is a real three-level PKI generated with OpenSSL:
/// a P-256 root signs an RSA-2048 intermediate, which signs the EC P-256 leaf
/// and a second "rogue" EC leaf. Expected pins were computed independently with:
/// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64`.
enum SPKIFixtures {

    /// EC P-256 leaf certificate (`CN=api.example.com`), signed by the intermediate.
    static let leafPin = "beUz+TqlcRTpiIwaLRK5pacxr9ojFYCXrKxk9mFJvJI="

    /// RSA-2048 intermediate CA certificate (`CN=Dynapins Test Intermediate CA`).
    static let intermediatePin = "lsOQCFJGjPMcf6RJhpLQHb1wWVP4lmmu9X8Ju2NjafA="

    /// A different EC P-256 leaf (`CN=rogue.example.com`) signed by the same intermediate.
    static let rogueLeafPin = "h3Kpr0DpnyvJxfsisuwRzG0QNGYrnhDa5dHlEhfaOtY="

    private static let leafBase64 = """
    MIICmDCCAYCgAwIBAgIUHu2/9N/0ah2KD4X6k4JOU1XiI6QwDQYJKoZIhvcNAQELBQAwKDEmMCQGA1UE\
    AwwdRHluYXBpbnMgVGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjYxMjA1MjAwMzM1WhcNMzYxMjAyMjAw\
    MzM1WjAaMRgwFgYDVQQDDA9hcGkuZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATZ\
    bn/kcuiIaQnP/EX3g1+5DoEFdKA6/+CGDjlwhF+plsZc8mWCOu3TLH0oUiRJNjeEQRAHNNa9TyVh13fq\
    Q1PQo4GSMIGPMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMB\
    MBoGA1UdEQQTMBGCD2FwaS5leGFtcGxlLmNvbTAdBgNVHQ4EFgQUsFpwIM4lT/KGHocLpAgboR85sYsw\
    HwYDVR0jBBgwFoAUtzL70NiG7YmBd2TcBtCCoc2VKF0wDQYJKoZIhvcNAQELBQADggEBAFXeJeiSxYq8\
    q+shXMOQ0o8KCDpipAUnATKyXj6duiUcKEbCYMBy7Itic/voVP4nv6P+VUp3Knets6WGUOLmNlZUCBbl\
    ucy1qMGgUStPBPAql/hDj0+CEWqMx3OuZQC/9lg1vt7U3Y21hDYo/XDuADNb3jshVMhIHodO4x7HFWya\
    p4dQ2Ogi9n01p7l0z1741xSIXK3ow3guWczWEsfKbqsu1IBcgylv+tD9qqGNXbwB0mBcMuc412U9LjrF\
    KjXUR39hkRSARLW2q1YKTG0ZxAhZxHC6Y5Q2eo4E42qmOLYysYnYrR7qg3xbDPts97lLO7A6AO7gNEWp\
    HFi2gpJpLmg=
    """

    private static let intermediateBase64 = """
    MIICeTCCAh6gAwIBAgIUdWdB2L7jLUvhBLL+LW2FRiw5GUgwCgYIKoZIzj0EAwIwIDEeMBwGA1UEAwwV\
    RHluYXBpbnMgVGVzdCBSb290IENBMB4XDTI2MTIwNTIwMDMzNVoXDTM2MTIwMjIwMDMzNVowKDEmMCQG\
    A1UEAwwdRHluYXBpbnMgVGVzdCBJbnRlcm1lZGlhdGUgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw\
    ggEKAoIBAQDYC45RRE/QFuE31S0V8fP9OqKzDjSfaGNpKRaq+3DuPLKyqP7esQCA2UJAiCJLo9gL0Sl\
    2Y7YMsHoCihTV03xNFy2rXaxDtvGBQ8X3uUw1jDq6Ro40pKiiwb1GSTJoZ6lvn/Rm1enOBs0YE6oNlN\
    Gj9nyJL8HiJIGhdvqxHEwAwQuItt9LxpGn8wqiO5eRLoQf/UadYMNFf3dVwTPpzN06rNrm2pHaTdHxw4\
    KTQhY59WwKOInz5s+3xI+HbKsbug0k0qRoZkEzukd2ziflNl2gNi8pCrEo82g3QCzNcDAK6/IRh1ebK0\
    c/D/uvy2dq7lwcbRAZHFIM97U1cKEwtq6vAgMBAAGjYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P\
    AQH/BAQDAgEGMB0GA1UdDgQWBBS3MvvQ2IbtiYF3ZNwG0IKhzZUoXTAfBgNVHSMEGDAWgBTjrwLQtrRU\
    idjyU3TmkyI0d1vsuTAKBggqhkjOPQQDAgNJADBGAiEA2sCiTJp8bELGVoGhDzvqIstLopkK/mteeX57\
    Bmcg1uMCIQCtPPZIs9mkTgjg5zRvRStZ7cClPEFgjvdGtbiCZs8OIQ==
    """

    private static let rogueLeafBase64 = """
    MIICnDCCAYSgAwIBAgIUHu2/9N/0ah2KD4X6k4JOU1XiI6UwDQYJKoZIhvcNAQELBQAwKDEmMCQGA1UE\
    AwwdRHluYXBpbnMgVGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjYxMjA1MjAwMzM1WhcNMzYxMjAyMjAw\
    MzM1WjAcMRowGAYDVQQDDBFyb2d1ZS5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\
    BHjrJ6X03LCKNKlmZRdx7P7sqpQpbq6dgnaQMt+5LJlQrgWHYY+5LWbr1npPdnGmTBlz2IDF6EtG1kUo\
    /1hAOJCjgZQwgZEwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUH\
    AwEwHAYDVR0RBBUwE4IRcm9ndWUuZXhhbXBsZS5jb20wHQYDVR0OBBYEFNXBlSrHyj2eZ9SREjPiXJPa\
    H23JMB8GA1UdIwQYMBaAFLcy+9DYhu2JgXdk3AbQgqHNlShdMA0GCSqGSIb3DQEBCwUAA4IBAQDDqMcx\
    Uc5ZzhEM/Axe4mxPZmcmUL/cWPlJ5eW53eMfaHg9lb+59HT/DDD/N+LZzmjWp+vFWcnaXguwf7QpT7uQ\
    rezSFSJgASXXSyVvW8QX7YKW4a9BrNmmE4Jfpa8ZvFuzGPwtiUqjA3FhDmCp/jb1AZF1Nrd7xOTgryUF\
    uHKDYZpb6Usjdc7NhakPz1q3meH3LwBFM8of8aDaz9rMZ6FSwxRsLk4Slb3xorJbDFXiQCrHH0zKjvDX\
    gwDUW4BHmzRuGyF9PIKNfzaDs9W47GmgWNwWDZxF1xeBshrVV0fiYe+L8KMIbgvQ4oEygEuFrP1m7zd4\
    8pO0RwtoCaUWQ5jN
    """

    static var leaf: SecCertificate { certificate(from: leafBase64) }
    static var intermediate: SecCertificate { certificate(from: intermediateBase64) }
    static var rogueLeaf: SecCertificate { certificate(from: rogueLeafBase64) }

    private static func certificate(from base64: String) -> SecCertificate {
        let normalized = base64.replacingOccurrences(of: "\\\n", with: "")
        guard let data = Data(base64Encoded: normalized),
              let certificate = SecCertificateCreateWithData(nil, data as CFData) else {
            fatalError("Invalid certificate fixture")
        }
        return certificate
    }
}
