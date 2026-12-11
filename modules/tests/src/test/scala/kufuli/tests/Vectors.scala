/*
 * Copyright (c) 2026 Ali Rashid.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package kufuli.tests

// Known-answer vectors, each from the primary source named beside it. Hex throughout.
object Vectors:
  /** Wycheproof aes_gcm_test.json tcId 91 */
  val gcm256_key: String = "92ace3e348cd821092cd921aa3546374299ab46209691bc28b8752d17f123c20"

  /** Wycheproof aes_gcm_test.json tcId 91 */
  val gcm256_iv: String = "00112233445566778899aabb"

  /** Wycheproof aes_gcm_test.json tcId 91 */
  val gcm256_aad: String = "00000000ffffffff"

  /** Wycheproof aes_gcm_test.json tcId 91 */
  val gcm256_msg: String = "00010203040506070809"

  /** Wycheproof aes_gcm_test.json tcId 91 */
  val gcm256_sealed: String = "e27abdd2d2a53d2f136b9a4a2579529301bcfb71c78d4060f52c"

  /** Wycheproof aes_gcm_test.json tcId 2 */
  val gcm128_key: String = "5b9604fe14eadba931b0ccf34843dab9"

  /** Wycheproof aes_gcm_test.json tcId 2 */
  val gcm128_iv: String = "921d2507fa8007b7bd067d34"

  /** Wycheproof aes_gcm_test.json tcId 2 */
  val gcm128_aad: String = "00112233445566778899aabbccddeeff"

  /** Wycheproof aes_gcm_test.json tcId 2 */
  val gcm128_msg: String = "001d0c231287c1182784554ca3a21908"

  /** Wycheproof aes_gcm_test.json tcId 2 */
  val gcm128_sealed: String = "49d8b9783e911913d87094d1f63cc7651e348ba07cca2cf04c618cb4d43a5b92"

  /** Wycheproof chacha20_poly1305_test.json tcId 1 */
  val chacha_key: String = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"

  /** Wycheproof chacha20_poly1305_test.json tcId 1 */
  val chacha_iv: String = "070000004041424344454647"

  /** Wycheproof chacha20_poly1305_test.json tcId 1 */
  val chacha_aad: String = "50515253c0c1c2c3c4c5c6c7"

  /** Wycheproof chacha20_poly1305_test.json tcId 1 */
  val chacha_msg: String =
    "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e"

  /** Wycheproof chacha20_poly1305_test.json tcId 1 */
  val chacha_sealed: String =
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"

  /** Wycheproof xchacha20_poly1305_test.json tcId 1 */
  val xchacha_key: String = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"

  /** Wycheproof xchacha20_poly1305_test.json tcId 1 */
  val xchacha_iv: String = "404142434445464748494a4b4c4d4e4f5051525354555657"

  /** Wycheproof xchacha20_poly1305_test.json tcId 1 */
  val xchacha_aad: String = "50515253c0c1c2c3c4c5c6c7"

  /** Wycheproof xchacha20_poly1305_test.json tcId 1 */
  val xchacha_msg: String =
    "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e"

  /** Wycheproof xchacha20_poly1305_test.json tcId 1 */
  val xchacha_sealed: String =
    "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"

  /** Wycheproof aes_gcm_siv_test.json tcId 107 */
  val gcmsiv_key: String = "0100000000000000000000000000000000000000000000000000000000000000"

  /** Wycheproof aes_gcm_siv_test.json tcId 107 */
  val gcmsiv_iv: String = "030000000000000000000000"

  /** Wycheproof aes_gcm_siv_test.json tcId 107 */
  val gcmsiv_aad: String = "01"

  /** Wycheproof aes_gcm_siv_test.json tcId 107 */
  val gcmsiv_msg: String = "0200000000000000"

  /** Wycheproof aes_gcm_siv_test.json tcId 107 */
  val gcmsiv_sealed: String = "1de22967237a813291213f267e3b452f02d01ae33e4ec854"

  /** Wycheproof aes_kwp_test.json tcId 167 */
  val kwp_key: String = "38e1b1d075d9d852b9a6c01c8ff6965af01bac457a4e339ae3e1d7b2ffacc0cd"

  /** Wycheproof aes_kwp_test.json tcId 167 */
  val kwp_msg: String = "80ad6820f1c90981e2ca42b817a345c1179d0a11d8e23a8adc0505e13d87295a"

  /** Wycheproof aes_kwp_test.json tcId 167 */
  val kwp_wrapped: String = "b63b7e0fec7e315816233db6758fd3e744b9f6a40862bdf866487e53bcb950d8b2649269e51b4475"

  /** Wycheproof aes_wrap_test.json tcId 104 */
  val kw_key: String = "38e1b1d075d9d852b9a6c01c8ff6965af01bac457a4e339ae3e1d7b2ffacc0cd"

  /** Wycheproof aes_wrap_test.json tcId 104 */
  val kw_msg: String = "80ad6820f1c90981e2ca42b817a345c1179d0a11d8e23a8adc0505e13d87295a"

  /** Wycheproof aes_wrap_test.json tcId 104 */
  val kw_wrapped: String = "7155ee932b0358d98182a23f7f427c774ab340a4757d0b6a63facd3de90578438cf03201c3f88057"

  /** Wycheproof pbkdf2_hmacsha256_test.json tcId 52 */
  val pbkdf2sha256_password: String =
    "523249584467597a5a4271363970667a4a714e744b7761545a4544494676766b6a6253417167566e456a6b456b454557504e69383653626a6e376b725764394d67"

  /** Wycheproof pbkdf2_hmacsha256_test.json tcId 52 */
  val pbkdf2sha256_salt: String = "d26b99043c8ba3a4"
  val pbkdf2sha256_iterations: Int = 4096

  /** Wycheproof pbkdf2_hmacsha256_test.json tcId 52 */
  val pbkdf2sha256_dk: String = "c8595fa30dc95fb839bebfcc230f06844b2f75a393570b22d6c14d647837b87a"

  /** Wycheproof pbkdf2_hmacsha1_test.json tcId 56 */
  val pbkdf2sha1_password: String =
    "523249584467597a5a4271363970667a4a714e744b7761545a4544494676766b6a6253417167566e456a6b456b454557504e69383653626a6e376b725764394d67"

  /** Wycheproof pbkdf2_hmacsha1_test.json tcId 56 */
  val pbkdf2sha1_salt: String = "d26b99043c8ba3a4"
  val pbkdf2sha1_iterations: Int = 4096

  /** Wycheproof pbkdf2_hmacsha1_test.json tcId 56 */
  val pbkdf2sha1_dk: String = "de22ce1289402528225f5e52e00dad82b394f1e593d2fa0fa83185137bef5ed2"

  /** Wycheproof mlkem_768_test.json tcId 1 */
  val mlkem768_seed: String =
    "cbfc4405d1b2a3a386c94c25e0f2d5f5ee92cb0388ff4d6aa04223086d51c3fd24752da14c9fc3b8ae0d9e4a8b1016b8d8fc69e229c03ea2ef08a4ae0cffc37f"

  /** Wycheproof mlkem_768_test.json tcId 1 */
  val mlkem768_ek: String =
    "8b9a7354e8c1c17a9898f96caf99bba1c625ae0983c4d26e60c12f59bc25d756182b17979e713fff129e6c336a2317770380858129cb91a902ea5455ca076c20e4158f393aa2783053d8acf92c3286a10436d72af3e8903ce22f8cbab18b1309aca205aa8a3da45807e5b60e6967a640a713a5b81b0d82bc406934e3c88910cc06f09a68bce991009bb56ae233296218ff5baf1f475390b8b7494a4e083645985437f2495a073222fea058e1672034151a2e14c2cbcb4ad9068c8e7bcb02886c4087c14bd8823ec66393fb2e12326b38e655dcab1c13cb2931358715c8be5153293229cc994a5702b7295a6a4a73249ac5a30a32a6b91dca768c177d8fa59054e548bee40257db6962a83b64ec6de0d3be7b1812c5d99e7a38cf54eaa8413aa0bd02bf374461f29c2b6aea56f7d33e10dbbc75bb1bf6b555213aac33e652443a186a618b6e9a293919693f1673ea159d0ee52c92d53e9a5cbd5f4c44419b5493f0286efcb9b5a2ad56a713c4f61ed431aa987805a90475391ccd4c7a28d884bf1a926b7675b9208897a89a6384c154acca3521c32a994949b2e80b2ff2518c0bbd34184cda443de498a05dfba9ce701bb914179a0188be0bcda6fbc2cd93afb042481b4a84d821160a1b0ade8bcb97dbaf681547cce0bca674151a261a21aa04fda318c921c38425b775b995cd7b4eb6369f0b211da186594de815fa3b53a68043e1946468a5899b90578ad49397306f71acab67c258fa17a31893b72d22151ce1afee150fe550bffde8a24fe4740dd43f387c7ad20b5cca5997879536c3071574901147727341c1a6fc8043e6454903e88217f0c92b9a4ac54a86e7909390878a35ba18c1e26b13049f41c522bc049d74db6f76caba39f23d8f07abc26a07a1caba71cb5c12fbc20a715450b2228d17b2ba985cfe2496b033b55f300baf992964388a5422298f627ba567730ddb03a195806a5c23a1d315481c52814b0681ea3c804b02c90688c2fbbce9b17d230a42f8b865417c9e93347f5ff624879962747c7eed886acd48a994b22064ca499c69aa4825be60260d12f63102799828b3ccebaa4340b749605017eb4598ff13a634500a48470de9078a34106267d25a0b144d8cdb1a4d527692153da013c0ab27ae2ca955e7c66238746022d50630892933a05c283a9f4c00c9f984646f75471081722ed3404ce60fed4a06702b8728b62d920b3224206ab0a4694f9c18e3162b529c16af04b87b4a61cd53a757906d67a139629585d423a3b0986f29c95984e2095ea4608784b0b31c20cbc36cfd60b773389fe5a8c0958211a35b2c45f21f51a08693c19bfc388c2d677a214ccc5a7cb0b67030fd6987503c91b0f2646985a9048489dd882bd4141f5419554eb738fa7333c5c57a4ce5541fd6b8ad454c2dea67ad1c6f848c0a44a1872e40a17d987075d762ba5aaa21d435dd079b989a8ee21a2ce898934a98a02d5b381c302a2d76948fa65de15666f57750d580ae1a541c700692dd0b0a6799b5cdb893413bb89bb65182f219a4bc3c80b43bb591bcd05ac6e9a366552558ed5c5fbe7b4acfc7b23372094f6a87f26c0c46646c55a888871324fea7536e586a5149b9b707c86ea076486a6822b9bbf59fbfcaedc13284b9813cabdd526e326a6832d3b36efc3102ef"

  /** Wycheproof mlkem_768_test.json tcId 1 */
  val mlkem768_c: String =
    "00e96c44eb5f5380d80b4cb05d608971a28fbe838b912b558bf9676c6c67c9692ed6ea063fc47b70d5d6004825c269b9cb8e68b5728d67f44844d97686a11154e3cbd4a6f9e47524d93d851bdce480d7762ded09be53d17cce3ee28dc5a06911c062b99b218355dd5822108c55e2c67f7ea0b74b6189b33b4589d8ff9d0c867d13edaaf1c5f724675320beda3e6acc673c048fa04a1b30f899227d5a555e08a412a47b7db75eb118a8844a71b186880426f6bb6e77186d18e753cbcce93c9fb76c729875b4d473eeca8dab9941969faef04df9ce3178e7341eab416d28bb7aee12bfb8f4c3df814eff45a0187329079acfc41a8e8dba7b08d111f02e37a1d2b69e57eef808fcc6ae23385534a420a93dfb6a95c73e2f1016177c4fe9d3ced769e277293aaceded6d07efc7890eaa885bd1e73f9e5da2b9cfda0d44cbc9090705ac2ce3e7bcd7775b593c706e45ddc97d3a65d9b7e73673f9473df5bfec689671f73e7f6ee77c730a8ebda1f0b2c112a71904d6f28a51d8d479f8323fb485e722f5c4d5857e95989a9cbaf273efd04fc3cbde98baa9969e095e88accecfbd12ef2155497a5b15fe91a70d1106b91a568363bfc2d6736cc8138cbc41ddf1e54fd40511e27d89e2c26c027b63c156e2bbb998faaed3d72186f0cc626dad39a782dcda2087fd13a9498e10b41b685646a227ea1166a5632c195983f4aba2b718b4074030d57126d34c38349892007acbea9e393b967dc3146b270f080a1f0bee90d65a095a6352a7718ed1717a8025a2bd38c66d120baf4247676a1fe044a57ce268c078f8ff46cc26fe4f9c7a03d6467adacb8418d26273662bce1f7bc00b906e0088e95dc0fb419e2232e85aac77b9e7cd563e604de5e1d3e9693dcd3b19865cf4250773691e7e0af9c2755cd31f49d1f96708f3ba2f0b98184525abb869e12d5cea0ac1740181a875035300b05a54b8d42ee3b4ae92b06e43cd807e2b096c977f23c61ef8c989c52ed83754076dea1323f639250bef61bdf903bf7961cec89ba6942d9d0647ac9c8195d93ed8abcedf25754644035719a5a0a1c8c0798912726a9a8258e4c10ae7485322ed9ba331f6f090c4b492a4fcf53d753cd34f28ec0443fce0724f43c89a3942169d5099a8f7430f38691ebce2e3fe4f600d82c7ccedf60673f8e5d4c1a9f84b8b5b23f5ed63defb6a7205e0a8b105bdc6ff4568fc78cb4456b02fedb7f4c48f6fd6b69216a3319821039db40e19a31a0b0c9d471d5a7a73865d26f8be3595525b1ec4a8579efd07ea98e2602e2bffdfd8febc5c7b4c736d326b5030ccc6faf9420a9c156a8f4516b9fff675459dfdcd4ef85d7adbdffd60f4a39628e399cc752c2e99ab2f431dc765e7c9d206bfe32649fbef4ef48b1d7936fc74766d724350ee2245a8d5f23fbc6c7ed8b57168ce1e864e49d7f8c475dcda140bd42473825b3c72eb8c54780188813011e1962a503f9b516e13226de6375b204733b0192183c8f55e870e61cf8947c3191790bc0b657bc43aebc9d86c"

  /** Wycheproof mlkem_768_test.json tcId 1 */
  val mlkem768_K: String = "76c10bb1d86d96d7eb18e298363e51f7728e113f455df7d15017940ed3541451"

  /** Wycheproof mldsa_65_sign_seed_test.json group 0 tcId 1 */
  val mldsa65_seed: String = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a"

  /** Wycheproof mldsa_65_sign_seed_test.json group 0 tcId 1 */
  val mldsa65_public: String =
    "f5408337d0fee65c28851226a5fa81b58464632c78e2a9bef70d330f2e3a5f74d9cf676aedd1067c91a5dd5d4edc46f868a93ffec9f44e254e44f682a153aeadf228e8db7c5fcfed30cc3408e261ab896876bee56660d2a7c1d7eac20c5754255206a178f7156295065ce7876f90c48f44bc37f3a00e32eefd3a4bb1e298fe283d106eaef92a33a594253a2a0790976a1d04636f8672d28c06c852ea8bb43b84bff512996e7616963d5b9a2906466a152c7ea9be178be35405683b44367af85d2daad87630c1e21ba5490154f0141780f5ed0407cb0b975dd56d5930f9b26413b843b83f3693304b0038bd3e4bb398868060ea18c9c67099376470a50deb052e4056743fbcdf0341b192663bd1c21ba3b3d5666e0d0e29c4e1ed0759ab0bd9d1d355011b94e0ff0c049b03ddb7138640667144fcacd7265f55a07e5387f1abd30c037cf14d436aa855f827049215440d8007f61460500d943f57ffb6bfee6fedd2fcec52882d7d8da1aab29e892c8beac3df3234b4a7d2eca3a45c6623c52bbdd07c1c94314b706988a52029f8f8b06e874b741d72926652c78c6ace2cfd8864eadb2e4b39cafe6e03e4edbafa2747db9bc42f92af8b031e3e380846b1bfd15ade88c285d6a6fffe91eafc8b17de6cbc68575f323cc09fc20e49e8efd76f9568bec486b78df4245428d8d0d5f53873e11de65fda4c770b521a8c67f5c51d48cc26358954514447881fd9a42e5891dac7e1db5249d7861b322111e5fb929bee9ff5e9d5a2667ba93e63fc03040d2e82648f89e89dec1d1d2dfb9efeceb7940f7dcbebeb5a239cc1c54d8f7d52cba220d0634e15df46a58280bc5a48840bd39274cfde150f9ad9a40f6398d715350925f0e0501944409f32331a362bdaaafb3d8ce71c964332d6afb7e684f99951246d88081c86744ae68133f22c53a4b5ae258f230a98491d2d43a79a6d0f4d54a3b62013965ac7c82d0507125a38a0277f81cbc1d46cef2a131c6f51b88ec0baae0c82a6a0e72831cb06f9116cff5111d597e01057d32805a008f52c9aec3311139bfb35982789ff83bdd0c31e9f1080e8ed8eb99fde66bafb29e3357389fe3785b60c78e229ef073e1b65e34d848bd4d8a4f251551e2d38d2546afbc205d3c6dab34d2b962b1afb44f1d22fc10c6744fcd6b636afd3cb414b16c2e0d708fe9f51ff19120bde693b028b6d1e6dbe37b4b8b3bc7c6f7a842701603869d3ded572500f085502efc8d3cc62b30e5cdbcb5e86d9c0d42973bf755df539cc0aea58f9148386db67bd2bf70cd12ccd96d5c66fb271416b772465228dc44b079178f9b766370b66a79b871faca246ca6f8f63be9f0668297ac446cad5cf4a83318b1b00ecbd283f0eecee60a9a37a27abdbdbe382e307970002837dfc0bd3934ebd008918fd4bd383c02c9d37f694996e989a49075767ebc4a2981ef5275455e026cb0bd70946cdd1fadaf251381d324f9efbb860d1b280c29685bab97d010676273b45cca12ac3966aae342c84e2357eccf252577743b8787967b40b07ef2d3d9e6c1a3bcb059cba0fdb7f0d4f815c242b8e14acd3375e608e9230ba3cf8718f43882a3e1e661a2bbe81830d34741f33473e263b3790abe67acf29f5df44865b2ffbc96975fd62738a64112deda5a2534fb0a23b3b3024df986391badf9041c593c313a7ca1e1fcffcb65b07b9a99337b4a4acf616cbe1553eb9541f38aa6247342905995233a28172ca13396b2a9662970120f82b92a213f43de7a232ccca3268265c9ce042d50915430a6c455f32277da42f9962fb9163b623231ebc080fa7b8e9f9021fcf85b98f9c483e4d2226b9326a5bcb2e7449ef029ae142d3a0f0c28bd4f7e9c51a12e1336f24dfacbc3f808a8f7dd683027bc948763b808fb0037394b8b41bc9b2ec7887e67584e03d11b15ca203b2bcb43f8881638c4e4eee7f846d09c7f89b7739df22b2c3acc235032ba8f7ae27b5b9d25733143e80a4cdde6770719c1e66ec2ce683612233e88fafff84c0745a98aa1254c8219c6c556348c2b5d1beeb61532d6bf7bde153271dc647460beb65fe0055b33fd6480dcbb9d7d471952cfa5be260c39721a8c5c89b9e966ae2dc9036451ec9f2c49433b2225e13f23e20c2bfba81a7b3a555883449238f7d48213e9f10ce19e76f1bdcfc73ee5524bd7d8be0a4b46784e238233c04fb99383ec7726f9717e1179dd14fba9ad6c2ebd1699f0ab0e57e6cad23875b029e89cfda06f51266ecd2eed4edafb51e82f2a506d57ba74da611774ca5fa2fff4a976519de425885e7d09219cf815b1767d4fc5a72c18918991a285086a6a766614a4d245387da50f28dd778fb33ab88c0918feba3768c55bb1f07aec33cfeed33d6faa4d34fd7227b365533c1e67dbc89f0b20195cf1cbd480d333ade1c9bb28308085b72ced430268c1492a27050c43668adc9cf8b8509447cfcd3c8f8d8eb554f704101786aa9ebca86991d250776a37a1f56fbf7d08e591f978da49c3870625879f70e2418aec5cba32fa8c346fa9038baebc35ad0068a4d03537aee14c2e71570a87490377fa8dd66f995aa044a522f0c7025a7ab2dd5ad30a64268dc112b7f9fa156df64d631f55f1d6edc55cec570a9c7372e29e02c8d4867bae249431dcf6ed2794a0183f0f7501201feca4a81d334c642fc8d38e9a90fa77429665e09e214797dfa455ff47c4f219d3a2cb0176bc2236455123c1c5da714ad29d580fb194f87173a18dc"

  /** Wycheproof mldsa_65_sign_seed_test.json group 0 tcId 1 */
  val mldsa65_msg: String = "48656c6c6f20776f726c64"

  /** Wycheproof mldsa_65_sign_seed_test.json group 0 tcId 1 */
  val mldsa65_sig: String =
    "69da5aec6d5f58fbf29439c520bd68b966e3dd2ca633b68351c2862344713a1e9c086a44f9a870a3ccc14de62d6c12b278c354d7197c4d6d7f83d1422b29b250f5ee3fec118311d905e5db2b4b8b23b8d542202d6652f6dc3f9d7ed51f2463082d3f145cfd0fa7ac548a47e91c1ccb1a55b215e90ab355bfc6d67154287b1dfae0fb530264dbb841a7684b396e5ca0459d795216416a9d232bc89b32e0f9461f53107c78e66c8e876554e8ddd501867b55dcfc1fb33f102e03373cdd192640f1027a08ce277b468f6ed0fe80a9d6cd2d6b2f7a3738c8325d95b0ccc6e7b9fb000c923b92298e0867d4a9f6dd5513e8001033c633bb1641ee66349487224dd43386c7fcc29916332066a868100d46e2c5b8354c28f087a024cba27694afc4c1665e0d72b37686919ad55052cc63a144febe4e2a0c9ae416e064e289f9f69cbb883665d1130826b7b74e30c94a2b98b67b471663e3d66326db3b43bebf958e8665b68eda90e8c5d9494b0c7c9ec48800910dd6d906b1fcd47a0aac462ac87b126d21b5ba150df61f752257ddf5a063b4a5b150371d625535e3b2874b9fe548960ff67931cd6c12496e8213e2ace6fff48e6bdc60310e49389f62579db26b92ad73e9d3f23942cab51784f48b3660b6450caecbb0df2aa4c8e56577f5ea450d2f7f51aacc0b304a62250bf2cae7b99dcd955b6596625d06da1c67f730b706fdba630f00fd891830d251484640b7258ab364d6fd9986878fffa69b7c44b92e43143affae8b098e1d27716850f37553bf266cdfb561abbcdbfeb80752b364434e64b80429b54cc88693ce03dc0fa147f0741b215f0728499bdc25140aafc976ac99e910ba8a8a50d21b7bddaa28626b3b90a93fd44077068357c81d36e735eda4362930adead4951a0baa104f384fc70e842a9f329e1868b07b455e9cc3fecd54805c9052e70f88c3b92fe0fc6a4d7dda18cf5694e5398860e439a1e19d5a66f2fbc0aacdd1a498711bb16054796c015a715395ef6174e37b04eda589b673c4d5dda737817fb52f392caf7a72d7a3e84b2180cb5b75bc8af065bdc05c3e4040435a1b160081352ac43e09cbf2ead6e09c2b0be0e37894888fe2812f68806f957c13fce6ff167bcee21d4f412ec95a4847f3db7bf441223a4d4ca9ed69adb4de8a4b5b01c775f2721226e6c59ff26fc38e1bb78a384b30e7b55f082e264d8f25e31518619ddd6b6a9faf8aa6cdb5eab75ed59a33825d5ef8b93bde5d120ada773fcc0852b918f4f03e2d2a543b15363adb823eb1f6c533b98d940411e1f5c1cf521f9f63d5454697608326625fffe01bf87f44187dad631df2898effd2c291d98222e564abe3b042b75e90c9c54667842fa8ebb68a1244bf8e0c3ae3ee5f97d5ddeefd986c4bd3f99d877c2cc2381a89abdc61713d38cee58bf69805a485c288d21b15843147066b4a74c69dc25de878e21d35fdfe6746feb4c166606bf3219e42cf63581e7e6bd6570f40f8fae590cedf5106fe57037ccb2324b74fca6500f6ed3d0736cdcc67d04f8fa9e80054a5bd7c8459fc1abb1c4c78677d7f6b325af94a0e5c9c7db0a748e12c5265e8724947d9b5c4bab1a8b6faec827cc41ec115ef3c2d7348cddabddfbc8436f3b41765e13f3762b3b45ed23156f085831e726a55d4b83848b3d1d3352aab9edcc0ac2388f2383f6301ad813b917ee3f23734e057832ae4cf65e668c9ddd0bdd0f9d8b6693254649668aa91a1fa5eb7c59859bb6ddd36c25f4a2223f5d688b480d0388fa307ea69298f9bf7737f6b3dbfda87b331affd75cd8d88f0460e98ebc2890b217bd6d11000a3a088cd837f4f8859a43f76afaaab05a0c3007a149d4d6b9155cadc2c9b55003efdec5012b6272b87183694c505f0446ede55f35b8ab201f9eda974ff840eccb0f004fa3acf753acd0613f66e2a6ac82e322199d37b4af83cbb3d98371c31be79bb42331e819644cbad2ce27a04e4c517998692cd8331552892e199a01a6922bda4d38ac4c01f708809e529c3216eaab399ef25b350ea213ba47126f278140e17391ca7139bd13c56f415e6b74aed8dbfbf38c95dc6db366fd72aa863a27fa1ebf198716400b978a3709e35039731930406588ebdffd35fa230a9b75fce41d7acd214ca4f0029896c137495eade0cf4d10fe621c73f01061acb077de72177ff5dbc6f0c5bec681aa34668ca4fcdd727525068b0b0e9072971b84ef6ce11d5c3c6024da40966703dcc2b33ae04f677677635a55db508f34f1403cdbe37960c8577dac3d848b29f3b5c5c6c56fb74f34c8f4634c04b8cce9b218f1760ca00e6de87efd14087c633469c892bf3e319443336733bb60cfb44941bfa25229aa24384d812db90fe74e0f93fda005eea87400736cabc036f71421b6657b1674d4a8f76cbbf3a8b1c0af82f72973927752257c532db439d96762ad64f102551a9d03f9ce3d8cc850c393c128bf8054bb55bb92ea31ec0706f083a9cf90424c617f8ad2a21225d1913c30e8f47a6b7131304d536a85596ebfd987b64b6bf3c51638d6c839214b53c3c10aa52bd9c6eb77fcf80b5e3b724dec1381d0e02207a6adc73ff53d9d1ffcee1c4a28fa5445ce518eee937074ff7a402f5bbcb362ff090415f9dbd93b62ee56dc8c50e4d2e34c6c621650c0dffe311484e95d68de77170c909c815828946aeeec7ede56bcf433e22fc63a33f764ced1f9242f3d26dc7558686e471f30fbe9304d3d56af8b23e72a4088970b24b2f7e968c1d0392eeeb0b0f0ac8c176547a5383d948ed15484b79e21314a1f28ed624f61e5aaecf2269e5b027e1910ffddede52fad4e8da224e8a10b079548fa7cd44172f4991adfd7623d13e5a19c812824bcf990c07c9721ded9093be6ce7bc7da3ac8c932133a64396b822be92b088844991596df893625a4ef24543bf75a10d7d17ff70350ef62ce3a7758aebbf9b3977b08becb9ea28376082f607965f2cded28bbdb39dab7e00833b0488370d221742b66e27d9ee2d9dd07f401bc22a62c8a9d8d3a290c63804991496aafa47a32578f583cfb53d0c2199055973440d7535e0da6cb2957f4e04002ecea68f9c3ff76cade27ed15fd7835989d0abb197fe32f68636139a42710644bb25860ff33f539200e3ccb8a7738422ca0fa0c744b4c19d15c5d4a3cb082e20a78e20b5a4965b043595cbcacad500b5adbb6cd597e6a4b9c5ea6a1f2e653b5474da277f1818048094ac9e0e1e0b20068d1c1ce5a114a4db7195057a6ce4d221c336fdc29190fee8ff855cae8b7f7c02eec21f972c827066d9c6dcc4a4179bc44ea9b88abe5124bf78b071e09e9af43f739a6e1030091fc091e73edc447f25c68bf84b8df7aa8f091ab42662b93e02c27003afc7b0ca69efcfa60bd53d4d78ceb7c4d2c8fd5ed7e8b35024de849e06400ad145fdb28348d22b317ccec704c401f88db1af2a5348223f5cefd914e404c9d73805d0de77211881486f1bf4aadacadd3ae2588f0db7b5e6957fed50a374f541cfe5e4e923c82ec47e5b3d2c70ad6760c79cd5080b490bdc75f9ef5e1d17f0978b1e8770775f902b9463e6980e1683b2454751ba2dad4a2e6460924bd60ff49b03230cb11fcd04a0388e60874c35d3f6cfc4dd487665e1b16578751eaea89e126bf58044596e3188c7a9631017be1f2dcd7d612331832ff8755460dc496aa99a61ea053c78e72607a18213ff9ef4bb880903b91e9a43e0b1f0ed1511b2eca2f4253fcfbd7d0faebf3680fbf0a45df231544882c9c46505c726d56905d02fd046c1652d8fd06d15286a1a8f8b69fbd825ca421fd80f5e9ba1a23f924937ad049adeec60c78fea1adf9b1ef7e8ac4d1ded18f1a801b0bda8fe9a88098825ff3eef5c1fc68cbea143310b39543293f3f5fbcf4773b02054c0bc79f00554947c7604b36389c0c45f597a88f3713456b4cfd83b30cb6520b624aa09c812066a8cd542dc67e19e4c92b562b4e0f6799fe57d9d4f4f3e0b6fabff4b1fc190bf1e78775ebcbe3655d370ca6c08f48decf6153a4989eeab6921f8475f85197f51d651e563994257df57977e5f219b4879751de57ab0374b407a21adb4ba520bb35e7b7508675bf49f4e432190451423cbd529fc79b22baae9cb1d8660c3a49c456ac03bc06c0ef3b02f7d8acd40919315206fb38e715139c9bd6f89a58634fe683df03f5bda719764f6c38131bc5ba1c53244472ef73834ade04b86ca08dd753141ac0a9a230e246735060a044018bc9b75d50134b20e6219c13f8325b5a0201e9453f6f012fe72e829ee1c637fe30037a9212a31c6e713726a6cd4cf2dd66ffdba77f1e2800e717940f231d04aa2e4e88dea084754947d848c0271856bfe659922408449858a81fa6583f062d96898d18ec53664f0067eb9b9c40ad2579ba9802abd8d1bf287e49d94ae397e784db14b5f7010ee4fc42e6e3c8ba80370afc188fcecaf466ea830d7b16362e5c9329980b981decc7174f3ff70a35d8a180ee12ed0cbffd4e8d14eb503387e4959f702d4293109e922eb561371f9ab21475821f8555d92f0aa1c3d841a6f1eabd4e663993636c754ce2b3c3f6a6b6d0b161e777b8296d7dce7fd162970496494d4f60716244a5a7fb7cee40e1d565e6566697e8f9300000000000000000000000005101318212b"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_info: String = "4f6465206f6e2061204772656369616e2055726e"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_skEm: String = "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_pkEm: String = "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_skRm: String = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_pkRm: String = "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_aad: String = "436f756e742d30"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_pt: String = "4265617574792069732074727574682c20747275746820626561757479"

  /** RFC 9180 A.1.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 32, kdf 1, aead 1),
    * encryptions[0]
    */
  val hpke_ct: String = "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"

  /** RFC 8032 7.1 TEST 1 */
  val ed25519_secret: String = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

  /** RFC 8032 7.1 TEST 1 */
  val ed25519_public: String = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

  /** RFC 8032 7.1 TEST 1 */
  val ed25519_signature: String =
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

  /** RFC 7748 6.1 */
  val x25519_alicePrivate: String = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"

  /** RFC 7748 6.1 */
  val x25519_alicePublic: String = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

  /** RFC 7748 6.1 */
  val x25519_bobPrivate: String = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"

  /** RFC 7748 6.1 */
  val x25519_bobPublic: String = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"

  /** RFC 7748 6.1 */
  val x25519_shared: String = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

  /** aws-lc crypto/digest_extra/digest_test.cc:235-236 (Ethereum Keccak-256 of "abc") */
  val keccak256_abc: String = "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"

  /** Wycheproof ecdsa_secp256r1_sha256_p1363_test.json tcId 1 */
  val p256_spki: String =
    "3059301306072a8648ce3d020106082a8648ce3d030107034200042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e"

  /** Wycheproof ecdsa_secp256r1_sha256_p1363_test.json tcId 1 */
  val p256_jwk_x: String = "KSexBRK64-3c_kZ4KBKLrSkDJpkZ9whgacjE32xzKDg"

  /** Wycheproof ecdsa_secp256r1_sha256_p1363_test.json tcId 1 */
  val p256_jwk_y: String = "x3h5ZOqsAOWSH7FJimD0YGdms9loUAFVjRqXTnNBUT4"

  /** Wycheproof ecdsa_secp256r1_sha256_p1363_test.json tcId 1 */
  val p256_msg: String = "313233343030"

  /** Wycheproof ecdsa_secp256r1_sha256_p1363_test.json tcId 1 */
  val p256_sig: String =
    "2ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e184cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd76"

  /** Wycheproof ecdsa_secp384r1_sha384_p1363_test.json tcId 1 */
  val p384_spki: String =
    "3076301006072a8648ce3d020106052b81040022036200042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f014274406174f"

  /** Wycheproof ecdsa_secp384r1_sha384_p1363_test.json tcId 1 */
  val p384_jwk_x: String = "LaV92hCJJ2pUP5_9rAv_DZdsrXHrcoDn2b_Z_uS9svIPR_-IgnQ4l3LZjMV1ITiq"

  /** Wycheproof ecdsa_secp384r1_sha384_p1363_test.json tcId 1 */
  val p384_jwk_y: String = "S20FTWnc8-JexJ34cHFeNIg7GDYZfXb4rZYuePZXG7x0B7DWCR-eTYjwFCdEBhdP"

  /** Wycheproof ecdsa_secp384r1_sha384_p1363_test.json tcId 1 */
  val p384_msg: String = "313233343030"

  /** Wycheproof ecdsa_secp384r1_sha384_p1363_test.json tcId 1 */
  val p384_sig: String =
    "12b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19daf2ca28e3113083ba8e4ae4cc45a0320abd3394f1c548d71840da9fc1d2f8f8900cf485d5413b8c2574ee3a8d4ca03995ca30240e09513805bf6209b58ac7aa9cff54eecd82b9f1"

  /** Wycheproof ecdsa_secp521r1_sha512_p1363_test.json tcId 1 */
  val p521_spki: String =
    "30819b301006072a8648ce3d020106052b810400230381860004005c6457ec088d532f482093965ae53ccd07e556ed59e2af945cd8c7a95c1c644f8a56a8a8a3cd77392ddd861e8a924dac99c69069093bd52a52fa6c56004a074508007878d6d42e4b4dd1e9c0696cb3e19f63033c3db4e60d473259b3ebe079aaf0a986ee6177f8217a78c68b813f7e149a4e56fd9562c07fed3d895942d7d101cb83f6"

  /** Wycheproof ecdsa_secp521r1_sha512_p1363_test.json tcId 1 */
  val p521_jwk_x: String = "AFxkV-wIjVMvSCCTllrlPM0H5VbtWeKvlFzYx6lcHGRPilaoqKPNdzkt3YYeipJNrJnGkGkJO9UqUvpsVgBKB0UI"

  /** Wycheproof ecdsa_secp521r1_sha512_p1363_test.json tcId 1 */
  val p521_jwk_y: String = "AHh41tQuS03R6cBpbLPhn2MDPD205g1HMlmz6-B5qvCphu5hd_ghenjGi4E_fhSaTlb9lWLAf-09iVlC19EBy4P2"

  /** Wycheproof ecdsa_secp521r1_sha512_p1363_test.json tcId 1 */
  val p521_msg: String = "313233343030"

  /** Wycheproof ecdsa_secp521r1_sha512_p1363_test.json tcId 1 */
  val p521_sig: String =
    "004e4223ee43e8cb89de3b1339ffc279e582f82c7ab0f71bbde43dbe374ac75ffbef29acdf8e70750b9a04f66fda48351de7bbfd515720b0ec5cd736f9b73bdf864501d74a2f6d95be8d4cb64f02d16d6b785a1246b4ebd206dc596818bb953253245f5a27a24a1aae1e218fdccd8cd7d4990b666d4bf4902b84fdad123f941fe906d948"

  /** Wycheproof ecdsa_secp256k1_sha256_p1363_test.json tcId 1 */
  val k256_spki: String =
    "3056301006072a8648ce3d020106052b8104000a03420004b838ff44e5bc177bf21189d0766082fc9d843226887fc9760371100b7ee20a6ff0c9d75bfba7b31a6bca1974496eeb56de357071955d83c4b1badaa0b21832e9"

  /** Wycheproof ecdsa_secp256k1_sha256_p1363_test.json tcId 1 */
  val k256_jwk_x: String = "uDj_ROW8F3vyEYnQdmCC_J2EMiaIf8l2A3EQC37iCm8"

  /** Wycheproof ecdsa_secp256k1_sha256_p1363_test.json tcId 1 */
  val k256_jwk_y: String = "8MnXW_unsxpryhl0SW7rVt41cHGVXYPEsbraoLIYMuk"

  /** Wycheproof ecdsa_secp256k1_sha256_p1363_test.json tcId 1 */
  val k256_msg: String = "313233343030"

  /** Wycheproof ecdsa_secp256k1_sha256_p1363_test.json tcId 1 */
  val k256_sig: String =
    "813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365900e75ad233fcc908509dbff5922647db37c21f4afd3203ae8dc4ae7794b0f87"

  /** RFC 7515 A.2 */
  val rs256_n: String =
    "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"

  /** RFC 7515 A.2 */
  val rs256_e: String = "AQAB"

  /** RFC 7515 A.2 */
  val rs256_jws: String =
    "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"

  /** RFC 7515 A.3 */
  val es256_x: String = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"

  /** RFC 7515 A.3 */
  val es256_y: String = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"

  /** RFC 7515 A.3 */
  val es256_jws: String =
    "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"

  /** RFC 8037 A.2, A.4 */
  val ed25519_jwk_x: String = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"

  /** RFC 8037 A.2, A.4 */
  val ed25519_jws: String =
    "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"

  /** RFC 7638 3.1 */
  val jkt_rsa_n: String =
    "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"

  /** RFC 7638 3.1 */
  val jkt_rsa_e: String = "AQAB"

  /** RFC 7638 3.1 */
  val jkt_rsa: String = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

  /** RFC 8037 A.3, the thumbprint of A.2's key (ed25519_jwk_x) */
  val jkt_okp: String = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"

  /** RFC 9449 4.1 Figure 2 */
  val dpop_proof: String =
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg"

  /** RFC 9449 6.1, the thumbprint of Figure 2's key */
  val dpop_jkt: String = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"

  /** RFC 9001 A.2 */
  val quic_aes_hp: String = "9f50449e04a0e810283a1e9933adedd2"

  /** RFC 9001 A.2 */
  val quic_aes_sample: String = "d1b1c98dd7689fb8ec11d242b123dc9b"

  /** RFC 9001 A.2 */
  val quic_aes_mask: String = "437b9aec36"

  /** RFC 9001 A.5 */
  val quic_cc_secret: String = "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"

  /** RFC 9001 A.5 */
  val quic_cc_key: String = "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"

  /** RFC 9001 A.5 */
  val quic_cc_hp: String = "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"

  /** RFC 9001 A.5 */
  val quic_cc_iv: String = "e0459b3474bdd0e44a41c144"

  /** RFC 9001 A.5 */
  val quic_cc_nonce: String = "e0459b3474bdd0e46d417eb0"

  /** RFC 9001 A.5 */
  val quic_cc_header: String = "4200bff4"

  /** RFC 9001 A.5 */
  val quic_cc_plaintext: String = "01"

  /** RFC 9001 A.5 */
  val quic_cc_ciphertext: String = "655e5cd55c41f69080575d7999c25a5bfb"

  /** RFC 9001 A.5 */
  val quic_cc_sample: String = "5e5cd55c41f69080575d7999c25a5bfb"

  /** RFC 9001 A.5 */
  val quic_cc_mask: String = "aefefe7d03"

  /** RFC 9001 A.5 */
  val quic_cc_pn: String = "654360564"

  /** RFC 9001 A.5 */
  val quic_cc_packet: String = "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"

  /** RFC 9052 C.1.2, Multiple Signers */
  val cose_sign_prot1: String = "a10126"

  /** RFC 9052 C.1.2, Multiple Signers */
  val cose_sign_sig1: String =
    "e2aeafd40d69d19dfe6e52077c5d7ff4e408282cbefb5d06cbf414af2e19d982ac45ac98b8544c908b4507de1e90b717c3d34816fe926a2b98f53afd2fa0f30a"

  /** RFC 9052 C.1.2, Multiple Signers */
  val cose_sign_prot2: String = "a1013823"

  /** RFC 9052 C.1.2, Multiple Signers */
  val cose_sign_sig2: String =
    "00a2d28a7c2bdb1587877420f65adf7d0b9a06635dd1de64bb62974c863f0b160dd2163734034e6ac003b01e8705524c5c4ca479a952f0247ee8cb0b4fb7397ba08d009e0c8bf482270cc5771aa143966e5a469a09f613488030c5b07ec6d722e3835adb5b2d8c44e95ffb13877dd2582866883535de3bb03d01753f83ab87bb4f7a0297"

  /** RFC 9052 C.7.1, the public keys of kid 11 (P-256) and bilbo.baggins@hobbiton.example (P-521) */
  val cose_sign_p256_x: String = "bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff"

  /** RFC 9052 C.7.1, the public keys of kid 11 (P-256) and bilbo.baggins@hobbiton.example (P-521) */
  val cose_sign_p256_y: String = "20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e"

  /** RFC 9052 C.7.1, the public keys of kid 11 (P-256) and bilbo.baggins@hobbiton.example (P-521) */
  val cose_sign_p521_x: String =
    "0072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad"

  /** RFC 9052 C.7.1, the public keys of kid 11 (P-256) and bilbo.baggins@hobbiton.example (P-521) */
  val cose_sign_p521_y: String =
    "01dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475"

  // RFC 9180 A.3.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 16, kdf 1, aead 1),
  // encryptions[0]
  val hpke_p256_info: String = "4f6465206f6e2061204772656369616e2055726e"

  // RFC 9180 A.3.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 16, kdf 1, aead 1),
  // encryptions[0]
  val hpke_p256_pkEm: String =
    "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4"

  // RFC 9180 A.3.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 16, kdf 1, aead 1),
  // encryptions[0]
  val hpke_p256_skRm: String = "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2"

  // RFC 9180 A.3.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 16, kdf 1, aead 1),
  // encryptions[0]
  val hpke_p256_pkRm: String =
    "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0"

  // RFC 9180 A.3.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 16, kdf 1, aead 1),
  // encryptions[0]
  val hpke_p256_aad: String = "436f756e742d30"

  // RFC 9180 A.3.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 16, kdf 1, aead 1),
  // encryptions[0]
  val hpke_p256_pt: String = "4265617574792069732074727574682c20747275746820626561757479"

  // RFC 9180 A.3.1 (aws-lc crypto/hpke/test-vectors.json, mode 0, kem 16, kdf 1, aead 1),
  // encryptions[0]
  val hpke_p256_ct: String = "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434"

  // Wycheproof ecdh_secp256r1_ecpoint_test.json, one test per result and flags
  // (tcId:verdict:point:pkcs8:shared)
  val points_p256: String =
    "1:Admitted:0462d5bd3372af75fe85a040715d0f502428e07046868b0bfdfa61d731afe44f26ac333a93a9e70a81cd5a95b5bf8d13990eb741c8c38872b4a07d275a014e30cf:3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104200612465c89a023ab17855b0a6bcebfd3febb53aef84138647b5352e02c10c346:53020d908b0219328b658b525f26780e3ae12bcd952bb25a93bc0895e1714285;2:Admitted:0362d5bd3372af75fe85a040715d0f502428e07046868b0bfdfa61d731afe44f26:3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104200612465c89a023ab17855b0a6bcebfd3febb53aef84138647b5352e02c10c346:53020d908b0219328b658b525f26780e3ae12bcd952bb25a93bc0895e1714285;3:Admitted:0458fd4168a87795603e2b04390285bdca6e57de6027fe211dd9d25e2212d29e62080d36bd224d7405509295eed02a17150e03b314f96da37445b0d1d29377d12c:3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104200a0d622a47e48f6bc1038ace438c6f528aa00ad2bd1da5f13ee46bf5f633d71a:0000000000000000000000000000000000000000000000000000000000000000;48:Admitted:047fffffffffffffffffffffffeecf2230ffffffffffffffffffffffffffffffff00000001c7c30643abed0af0a49fe352cb483ff9b97dccdf427c658e8793240d:3041020100301306072a8648ce3d020106082a8648ce3d03010704273025020101042055d55f11bb8da1ea318bca7266f0376662441ea87270aa2077f1b770c4854a48:6fd26661851a8de3c6d06f834ef3acb8f2a5f9c136a985ffe10d5eeb51edcfa3;111:Admitted:04851eb1b8699d1cc01c6b6048139797dab3981c924f9ef81bd1f464c3182c870901285b2ae7cbcabfd5bccb9441eb3376b491595f60a1ec21dbe9f972bc32abbe:3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420e461c5b5e63d75b4c8c123bf8b9cd45e712af08f7e2e494a8f255ac9d80e058b:6d03fef6b354840f4642fba1c8fce9f7d1cda8ae27b6ca01510fb44573fdaffb;315:Admitted:0431028f3377fc8f2b1967edaab90213acad0da9f50897f08f57537f78f116744743a1930189363bbde2ac4cbd1649cdc6f451add71dd2f16a8a867f2b17caa16b:3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104200000000000000000000000000000000000000000000000000000000000000003:85a0b58519b28e70a694ec5198f72c4bfdabaa30a70f7143b5b1cd7536f716ca;330:Admitted:04023819813ac969847059028ea88a1f30dfbcde03fc791d3a252c6b41211882eaf93e4ae433cc12cf2a43fc0ef26400c0e125508224cdb649380f25479148a4ad:3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104202a265f8bcbdcaf94d58519141e578124cb40d64a501fba9c11847b28965bc737:4d4de80f1534850d261075997e3049321a0864082d24a917863366c0724f5ae3;332:NotOnCurve:0400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000:3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104207e4aa54f714bf01df85c50269bea3a86721f84afe74f7b41ea58abcf3474e88d:;348:Malformed::3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104207e4aa54f714bf01df85c50269bea3a86721f84afe74f7b41ea58abcf3474e88d:;349:NotOnCurve:02fd4bf61763b46581fd9174d623516cf3c81edd40e29ffa2777fb6cb0ae3ce535:3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104206f953faff3599e6c762d7f4cabfeed092de2add1df1bc5748c6cbb725cf35458:;350:NotOnCurve:03efdde3b32872a9effcf3b94cbf73aa7b39f9683ece9121b9852167f4e3da609b:3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420d27edf0ff5b6b6b465753e7158370332c153b468a1be087ad0f490bdb99e5f02:"

  // Wycheproof ecdh_secp384r1_ecpoint_test.json, one test per result and flags
  // (tcId:verdict:point:pkcs8:shared)
  val points_p384: String =
    "1:Admitted:04790a6e059ef9a5940163183d4a7809135d29791643fc43a2f17ee8bf677ab84f791b64a6be15969ffa012dd9185d8796d9b954baa8a75e82df711b3b56eadff6b0f668c3b26b4b1aeb308a1fcc1c680d329a6705025f1c98a0b5e5bfcb163caa:304e020100301006072a8648ce3d020106052b81040022043730350201010430766e61425b2da9f846c09fc3564b93a6f8603b7392c785165bf20da948c49fd1fb1dee4edd64356b9f21c588b75dfd81:6461defb95d996b24296f5a1832b34db05ed031114fbe7d98d098f93859866e4de1e229da71fef0c77fe49b249190135;2:Admitted:02790a6e059ef9a5940163183d4a7809135d29791643fc43a2f17ee8bf677ab84f791b64a6be15969ffa012dd9185d8796:304e020100301006072a8648ce3d020106052b81040022043730350201010430766e61425b2da9f846c09fc3564b93a6f8603b7392c785165bf20da948c49fd1fb1dee4edd64356b9f21c588b75dfd81:6461defb95d996b24296f5a1832b34db05ed031114fbe7d98d098f93859866e4de1e229da71fef0c77fe49b249190135;3:Admitted:04490e96d17f4c6ceccd45def408cea33e9704a5f1b01a3de2eaaa3409fd160d78d395d6b3b003d71fd1f590fad95bf1c9d8665efc2070d059aa847125c2f707435955535c7c5df6d6c079ec806dce6b6849d337140db7ca50616f9456de1323c4:304e020100301006072a8648ce3d020106052b81040022043730350201010430a2b6442a37f8a3759d2cb91df5eca75b14f5a6766da8035cc1943b15a8e4ebb6025f373be334080f22ab821a3535a6a7:000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000;46:Admitted:04000000000000000000000000000000000000000000000000000000001f03123b0000000000000000000000000000000071bd1e700c34075c3cade8ce29d33724af68a7672b265a4e157055360440ab7c461b8e9ac8024e63a8b9c17c00000000:304e020100301006072a8648ce3d020106052b810400220437303502010104302bc15cf3981eab6102c39f9a925aa1309db59c2c02a54411928d73c3945d157848dc36959efef7495c8528ea284c1c97:ea817dff44f1944a38444498f1b6c1a70a8b913aa326bc2acc5068805d8ddd7a5e41b8ee5b8371a1cf3f7a094258e3a6;95:Admitted:0487221e1bb91d5b6f6852b8026b4f07fa3feed095f9173896854132a1ef7740205f57a5a8f157ea59837b27677e465bc86385be41e0220ccb27e61d1539ac35c0230c1a7085fa1b35a4fccbee2f31c91ec56ad0e20d718c66e2329e09f96f2ceb:304e020100301006072a8648ce3d020106052b81040022043730350201010430938f3dbe37135cd8c8c04182952f6e6f9bfe7a4cff4eacf90612a48865dc43e9b5d230f761d1fc4dfb69be20e84ccc8f:f722b9e9bc9ae1658fe88be2b585cc97ca6e3ceb0be0b7cf6a948726686d9182045fa7291cb185164f8e777649242dc4;760:Admitted:04e9dfaaab808b3aac1ccca7cc6242a7ee583249afe8ee8f66b904cc8eec34ad334456e00f33a94de8b5169cf0199550c020156e9651734ff999c5f3ea62b83d0083a6093f234457251ecf72c41e4df7cea2420b5454a7f690034380bac981e92e:304e020100301006072a8648ce3d020106052b81040022043730350201010430000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003:455aea9924330bd6d2d6403478327900e172e93598e254cf6d8eb13f0a3d21be51a46107333844e61dfa3d80df6928e9;773:NotOnCurve:04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000:304e020100301006072a8648ce3d020106052b81040022043730350201010430c6cafb74e2a50c82c7a63d13294bfea13d0bc504ba2b08a392c9081bf3815d9e44d969ed7f05ffd1d8594355053c6147:;789:Malformed::304e020100301006072a8648ce3d020106052b81040022043730350201010430c6cafb74e2a50c82c7a63d13294bfea13d0bc504ba2b08a392c9081bf3815d9e44d969ed7f05ffd1d8594355053c6147:;790:NotOnCurve:024424530ea70bace90601f8d5869e4179a6cd689b6a18fdfec50cecf17cb836d24820211ada67815b42c2c2606303f69e:304e020100301006072a8648ce3d020106052b810400220437303502010104302b9e57572da6cf4fb58cb94eab8df19383a136f219f2a515776a8bf48e1538dd1d811946c16d9f0184c9ce5cdf1dac51:"

  // RFC 7468 10 Figure 12: a secp256k1 PrivateKeyInfo, its DER
  val rfc7468_secp256k1_pkcs8: String =
    "308184020100301006072a8648ce3d020106052b8104000a046d306b020101042055c07f50d3f16a547dcc36008d021f8e88d40e242e1a7489ac5104cd93d3ffdda144034200049ced426d82717f69ba9633ad13dd734913306fe5ecfd4ddc0a1f433ac69336abee77c26b0dfde60b760b638017770c1987b4f8a50a48852025f2680f33f4b909"

  // RFC 7468 13 Figure 15: a P-384 SubjectPublicKeyInfo, its DER
  val rfc7468_p384_spki: String =
    "3076301006072a8648ce3d020106052b81040022036200049f52e5c0b37f2816104551fa1df20c4f37c4a89395ced2de90b721a76862efc70268c63cd4506562cf09f65ee4adcf8ce1a05e0866058db6be8625edb4958f2fbc9d944fb9506e143649f7128b3c122641ca2f4356cc9fcbd79e8e1fbc017829"

  // an RSA-2048 key's SubjectPublicKeyInfo, from pyca/cryptography 50.0.0, apart from kufuli: RFC
  // 8230's PSS over RFC 9052's Sig_structure
  val pss_rsa_spki: String =
    "30820122300d06092a864886f70d01010105000382010f003082010a0282010100bb5fc4d68a463575bd2466deef05b62c06f6bb7a1208518f4ac8a0b5340b94383a1ed3b0b35bdfcea79982f429798810252c1f5a32028f7828a338afa5b2d26bfaeab214cfeed4c9792c5a11a60abc673ce9545157951cae4966898cfaf174b0560794b016ccd870fa4319d970b46bf23477d40dee3c123596af04bbb09e6118ccb193b9e216dac238b370d851a62856e85fb977e3e0635ccab6f1688dd8d4f11a696a22db55f1cad6669abbb3a568cb2971f0202a4cdbfdbb5132c66cb4224847a40d10b59e3a2b27804dec6457f320278e67dfab603b054492073d74fd371f7b85a01c126616c5bd4220f56392b13ac390caa322db28d28dda783d2f5bb5790203010001"

  // COSE_Sign1 under PS384, from pyca/cryptography 50.0.0, apart from kufuli: RFC 8230's PSS over
  // RFC 9052's Sig_structure
  val pss_cose_ps384: String =
    "d28444a1013825a058186120636c61696d207369676e656420656c7365776865726559010058a956eeb6e9efa7041da772419bd764f910cf334e4630870d915ca398785d8306fb1dfab9cf889c4fb6379ddd8ddb180daefec8d879e7371d7fe664ca7a587306ed5f5093421a79839536689c721ca776449b50c202e6a6667b19023a8faa6e2c70046e9b7cb687f8352c57ee8c77abb2c3d6b277a4d8feb3baa7f39e41a98674a9b0fa3b773fdf8e9dcab49fab8d9254072fb6df2fb68a6dfd9eb5fbd8e26635c02b2ee166a30a4f167dcc56587412d25c59899581162b2a0e2b94f1989a9bb2dbdf1fd19f9a228538eaed448e4f2ef9bf6ad5199682ee50b5b32437842abb90e2207c86ec5c61d910c714168d3f92f10a3732756f9f89fec83b01b5f59586"

  // the PS384 message, its payload changed under the signature, from pyca/cryptography 50.0.0,
  // apart from kufuli: RFC 8230's PSS over RFC 9052's Sig_structure
  val pss_cose_ps384_changed: String =
    "d28444a1013825a058186120636c61696d207369676e656420656c7365776865722159010058a956eeb6e9efa7041da772419bd764f910cf334e4630870d915ca398785d8306fb1dfab9cf889c4fb6379ddd8ddb180daefec8d879e7371d7fe664ca7a587306ed5f5093421a79839536689c721ca776449b50c202e6a6667b19023a8faa6e2c70046e9b7cb687f8352c57ee8c77abb2c3d6b277a4d8feb3baa7f39e41a98674a9b0fa3b773fdf8e9dcab49fab8d9254072fb6df2fb68a6dfd9eb5fbd8e26635c02b2ee166a30a4f167dcc56587412d25c59899581162b2a0e2b94f1989a9bb2dbdf1fd19f9a228538eaed448e4f2ef9bf6ad5199682ee50b5b32437842abb90e2207c86ec5c61d910c714168d3f92f10a3732756f9f89fec83b01b5f59586"

  // COSE_Sign1 under PS512, from pyca/cryptography 50.0.0, apart from kufuli: RFC 8230's PSS over
  // RFC 9052's Sig_structure
  val pss_cose_ps512: String =
    "d28444a1013826a058186120636c61696d207369676e656420656c736577686572655901003792e498fdf6a753d6a057977ba24edea88c9cdfe052ea25190dfe9221137dc98be9b76c11b9248a5df6c39cadce5a2cefd21fdd084ce661f8a16afb1f9f2c1429d7d18a77b32d060d82dd1c14eb652706c3eae5828e1e45dc2718f0fff0e5890e7b6b9d73ac07a8b238ff3949471f8e40308091bfc0729890e734162f5a5ac58360b3c58a7e06e3b9021d26ef75b783fc1f0ff5aad760b62bdd1fbbd215934e7da33de0352d64311dc8c4da4d811bea89a3fb7a90f6c261faceef077c2a9cd1bb9d4968ea41e642b0d8b2b749e8d2afa387c77e72fdedb05ce4210b256f79933bd5df87aec3d2ffd69d119cd46ae8a0a8821c6d4bef57087a20e0e295cfe028"

  // the PS512 message, its payload changed under the signature, from pyca/cryptography 50.0.0,
  // apart from kufuli: RFC 8230's PSS over RFC 9052's Sig_structure
  val pss_cose_ps512_changed: String =
    "d28444a1013826a058186120636c61696d207369676e656420656c736577686572215901003792e498fdf6a753d6a057977ba24edea88c9cdfe052ea25190dfe9221137dc98be9b76c11b9248a5df6c39cadce5a2cefd21fdd084ce661f8a16afb1f9f2c1429d7d18a77b32d060d82dd1c14eb652706c3eae5828e1e45dc2718f0fff0e5890e7b6b9d73ac07a8b238ff3949471f8e40308091bfc0729890e734162f5a5ac58360b3c58a7e06e3b9021d26ef75b783fc1f0ff5aad760b62bdd1fbbd215934e7da33de0352d64311dc8c4da4d811bea89a3fb7a90f6c261faceef077c2a9cd1bb9d4968ea41e642b0d8b2b749e8d2afa387c77e72fdedb05ce4210b256f79933bd5df87aec3d2ffd69d119cd46ae8a0a8821c6d4bef57087a20e0e295cfe028"
end Vectors
