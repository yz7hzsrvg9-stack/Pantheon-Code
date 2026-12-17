# CA certificate provenance

The shipped `Source/ThirdParty/Resources/cacert.pem` is inherited unchanged from the public Pantheon project:

https://github.com/yz7hzsrvg9-stack/Pantheon/blob/main/Source%20Files/ThirdParty/Resources/cacert.pem

Git blob: `2f83a424c16d201c25d2012c905fc0ad505637b9`.
SHA-256: `db744c21f8449609433c0c5dd1c11e3ad9a1015641d0a04a837870efb095185c`.
Size: 178,939 bytes; 119 PEM certificates.

The originating project's notices identify the bundle as Mozilla CA-store data converted to PEM through curl's CA extraction distribution. Mozilla contributors retain the rights in the store; its licence is MPL-2.0. The licence is included at `ThirdParty/Licenses/MPL-2.0.txt`.

This inherited file contains no conversion header. Its exact original curl download date and Mozilla source revision were not retained, so no particular extraction date or Mozilla revision is asserted here. It has not been replaced or refreshed as part of release packaging.

Upstream provenance and licence explanation: https://curl.se/docs/caextract.html . The converted PEM store does not retain all Firefox trust constraints; this release makes no broader trust-store equivalence claim.
