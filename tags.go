package remeta

// Tag identifies an entry in an RPM header.
type Tag uint32

// TagType is the on-disk data type of a header entry.
type TagType uint32

// Header entry data types.
const (
	TypeNull        TagType = 0
	TypeChar        TagType = 1
	TypeInt8        TagType = 2
	TypeInt16       TagType = 3
	TypeInt32       TagType = 4
	TypeInt64       TagType = 5
	TypeString      TagType = 6
	TypeBin         TagType = 7
	TypeStringArray TagType = 8
	TypeI18NString  TagType = 9
)

// size returns the per-element size (and alignment) of fixed-size types,
// 1 for byte-oriented types, and 0 for unknown types.
func (t TagType) size() int {
	switch t {
	case TypeChar, TypeInt8, TypeBin, TypeString, TypeStringArray, TypeI18NString:
		return 1
	case TypeInt16:
		return 2
	case TypeInt32:
		return 4
	case TypeInt64:
		return 8
	default:
		return 0
	}
}

// Region tags.
const (
	tagHeaderImage      Tag = 61
	tagHeaderSignatures Tag = 62
	tagHeaderImmutable  Tag = 63
	TagHeaderI18NTable  Tag = 100
)

// Signature header tags.
const (
	SigTagDSA           Tag = 267 // header-only OpenPGP signature, non-RSA keys
	SigTagRSA           Tag = 268 // header-only OpenPGP signature, RSA keys
	SigTagSHA1          Tag = 269 // hex SHA1 of the main header
	SigTagLongSize      Tag = 270 // header + payload size (64-bit)
	SigTagSHA256        Tag = 273 // hex SHA256 of the main header
	SigTagOpenPGP       Tag = 278 // rpm v6: base64 OpenPGP signatures (header only)
	SigTagSHA3_256      Tag = 279 // hex SHA3-256 of the main header (rpm v6)
	SigTagSize          Tag = 1000
	SigTagPGP           Tag = 1002 // header+payload signature, RSA
	SigTagMD5           Tag = 1004 // MD5 of header + payload
	SigTagGPG           Tag = 1005 // header+payload signature, non-RSA
	SigTagPGP5          Tag = 1006
	SigTagPayloadSize   Tag = 1007
	SigTagReservedSpace Tag = 1008
)

// signatureTags are the signature-header tags holding cryptographic
// signatures over the main header (and possibly the payload). All of them
// are invalidated by any change to the main header.
var signatureTags = []Tag{SigTagDSA, SigTagRSA, SigTagOpenPGP, SigTagPGP, SigTagGPG, SigTagPGP5}

// Main header tags used by this package.
const (
	TagName              Tag = 1000
	TagVersion           Tag = 1001
	TagRelease           Tag = 1002
	TagEpoch             Tag = 1003
	TagSummary           Tag = 1004
	TagDescription       Tag = 1005
	TagBuildTime         Tag = 1006
	TagBuildHost         Tag = 1007
	TagDistribution      Tag = 1010
	TagVendor            Tag = 1011
	TagLicense           Tag = 1014
	TagPackager          Tag = 1015
	TagGroup             Tag = 1016
	TagURL               Tag = 1020
	TagArch              Tag = 1022
	TagSourceRPM         Tag = 1044
	TagProvideName       Tag = 1047
	TagRequireFlags      Tag = 1048
	TagRequireName       Tag = 1049
	TagRequireVersion    Tag = 1050
	TagConflictFlags     Tag = 1053
	TagConflictName      Tag = 1054
	TagConflictVersion   Tag = 1055
	TagObsoleteName      Tag = 1090
	TagProvideFlags      Tag = 1112
	TagProvideVersion    Tag = 1113
	TagObsoleteFlags     Tag = 1114
	TagObsoleteVersion   Tag = 1115
	TagDistURL           Tag = 1123
	TagDistTag           Tag = 1155
	TagBugURL            Tag = 5012
	TagRecommendName     Tag = 5046
	TagRecommendVersion  Tag = 5047
	TagRecommendFlags    Tag = 5048
	TagSuggestName       Tag = 5049
	TagSuggestVersion    Tag = 5050
	TagSuggestFlags      Tag = 5051
	TagSupplementName    Tag = 5052
	TagSupplementVersion Tag = 5053
	TagSupplementFlags   Tag = 5054
	TagEnhanceName       Tag = 5055
	TagEnhanceVersion    Tag = 5056
	TagEnhanceFlags      Tag = 5057
	TagRPMFormat         Tag = 5114 // rpm v6: package format version
	TagSourceNEVR        Tag = 5120 // rpm v6: NEVR of the source package
)

// Main header tags describing the (compressed) payload as stored in the
// file. Read checks them against the payload before anything is edited.
// The *ALT variants (5097 and others) describe the uncompressed payload and
// are not checked: that would mean decompressing it.
const (
	tagPayloadDigest     Tag = 5092 // hex digest(s) of the payload; PAYLOADSHA256 in rpm 6
	tagPayloadDigestAlgo Tag = 5093 // PGPHASHALGO_* of tagPayloadDigest; SHA256 when absent
	tagPayloadSize       Tag = 5112 // rpm v6: payload size in bytes
	tagPayloadSHA512     Tag = 5121 // rpm v6
	tagPayloadSHA3_256   Tag = 5123 // rpm v6
)
