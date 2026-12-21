# CloudFront custom-origin address family fixture

Official references:
- [CustomOriginConfig](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CustomOriginConfig.html): optional IpAddressType, values ipv4, ipv6, dualstack.
- [IPv6 origin requests](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-enable-ipv6.html): IPv4-only is the documented default for ordinary custom origins.
- [UpdateDistribution](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateDistribution.html): full configuration XML, If-Match/ETag, and IpAddressType after HTTPSPort in CustomOriginConfig.

OriginPilot does not infer the outbound family from DNS or health probes. A blank per-origin selection preserves the provider setting. Explicit values are applied only when switching to a different configured origin and confirmed by a later provider read. Omitted provider IpAddressType represents the documented IPv4 default. Existing simple custom-origin eligibility, complete XML preservation outside authorized fields and ETag checks remain unchanged. Ambiguous or malformed XML and HTTP non-2xx provider calls do not confirm a mutation.

The stateful adapter fixture uses only an isolated loopback fake service and synthetic credentials: IPv4 default to IPv6 to dualstack to IPv4, with viewer IPv6 on/off, actual GET/PUT and ETag, unrelated XML preservation, conservative non-success statuses and mismatched readback. It does not prove production authorization, DNS, AWS signature interoperability or actual user traffic. The browser fixture validates explicit choice/default omission, provider change clearing, and 320/390/1440 controls.
