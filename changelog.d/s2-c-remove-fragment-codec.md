### Removed (capsulectl): `EncodeFragmentZ1`, `DecodeFragmentAny`, and `FragmentMaxInflated`

Removed the unused `z1.` compressed URL-fragment codec (`capsulectl/cli/fragment_codec.go`), including its three exported identifiers `EncodeFragmentZ1`, `DecodeFragmentAny`, and `FragmentMaxInflated` (reversing the file comment that kept it for a possible future viewer; last commit holding the code: `d5f95cf5dc0a83f22520af226c17a151015f1dbf`). `permalink` and `aacbundle.DecodeFragment` are unchanged.
