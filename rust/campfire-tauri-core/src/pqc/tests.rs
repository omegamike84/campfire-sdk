use super::*;
use serde_json::Value;
use sha2::{Digest, Sha384};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

    #[test]
    fn verifies_pqc_v1_vectors_byte_for_byte() {
        let raw = include_str!("../../../../vectors/pqc_v1_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("parse pqc_v1_vectors.json");

        // Hybrid KEM decapsulation matches exact shared secret
        let hkem = &v["hybrid_kem"];
        let dk_priv = hex::decode(hkem["dk_kem_priv_hex"].as_str().unwrap()).unwrap();
        let dk_pub = hex::decode(hkem["dk_kem_pub_hex"].as_str().unwrap()).unwrap();
        let kem_ct = hex::decode(hkem["kem_ciphertext_hex"].as_str().unwrap()).unwrap();
        let expected_ss = hex::decode(hkem["shared_secret_hex"].as_str().unwrap()).unwrap();
        assert_eq!(kem_public_from_private(&dk_priv).unwrap(), dk_pub);
        assert_eq!(kem_decapsulate(&dk_priv, &kem_ct).unwrap(), expected_ss);

        // Fresh KEM roundtrip
        let (fpub, fpriv) = kem_keygen().unwrap();
        let (fct, fss1) = kem_encapsulate(&fpub).unwrap();
        let fss2 = kem_decapsulate(&fpriv, &fct).unwrap();
        assert_eq!(fss1, fss2);

        // Hybrid signature verify & fresh roundtrip
        let hsig = &v["hybrid_sig"];
        let ik_pub = hex::decode(hsig["ik_sig_pub_hex"].as_str().unwrap()).unwrap();
        let ik_priv = hex::decode(hsig["ik_sig_priv_hex"].as_str().unwrap()).unwrap();
        let dom = hsig["domain_prefix_utf8"].as_str().unwrap().as_bytes();
        let msg = hex::decode(hsig["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(hsig["signature_hex"].as_str().unwrap()).unwrap();
        let fp = hsig["fingerprint_sha384_hex"].as_str().unwrap();
        assert_eq!(hex::encode(sha384_bytes(&ik_pub)), fp);
        assert_eq!(sig_public_from_private(&ik_priv).unwrap(), ik_pub);
        assert!(hybrid_verify(&ik_pub, dom, &msg, &sig));
        let fresh_sig = hybrid_sign(&ik_priv, dom, &msg).unwrap();
        assert!(hybrid_verify(&ik_pub, dom, &msg, &fresh_sig));

        // AEAD root + reply messages
        let aead = &v["aead_message"];
        let cek = hex::decode(aead["cek_hex"].as_str().unwrap()).unwrap();
        for case_name in ["root_message", "reply_message"] {
            let c = &aead[case_name];
            let ch = c["channel_id"].as_str().unwrap();
            let obj = c["obj_uuid"].as_str().unwrap();
            let auth = c["author_id"].as_str().unwrap();
            let epoch = c["epoch"].as_u64().unwrap();
            let rep = c["reply_to_id"].as_str();
            let nonce = hex::decode(c["nonce_hex"].as_str().unwrap()).unwrap();
            let expected_k = hex::decode(c["k_obj_hex"].as_str().unwrap()).unwrap();
            let expected_aad = hex::decode(c["aad_hex"].as_str().unwrap()).unwrap();
            let pt = hex::decode(c["plaintext_hex"].as_str().unwrap()).unwrap();
            let expected_ct = hex::decode(c["ciphertext_with_tag_hex"].as_str().unwrap()).unwrap();
            assert_eq!(derive_obj_key(&cek, &nonce, obj).unwrap(), expected_k);
            assert_eq!(build_message_aad(ch, obj, auth, epoch, rep).unwrap(), expected_aad);
            assert_eq!(aead_encrypt(&expected_k, &nonce, &pt, &expected_aad).unwrap(), expected_ct);
            assert_eq!(aead_decrypt(&expected_k, &nonce, &expected_ct, &expected_aad).unwrap(), pt);
        }

        // MEK derivation
        let mek = &v["mek"];
        let mek_cek = hex::decode(mek["cek_hex"].as_str().unwrap()).unwrap();
        let mek_ch = mek["channel_id"].as_str().unwrap();
        for case in mek["cases"].as_array().unwrap() {
            let ep = case["epoch"].as_u64().unwrap();
            let exp = hex::decode(case["mek_hex"].as_str().unwrap()).unwrap();
            assert_eq!(derive_mek(&mek_cek, mek_ch, ep).unwrap(), exp);
        }

        // Argon2id Password KDF
        let pk = &v["password_kdf"];
        let master = argon2_derive(
            pk["password_utf8"].as_str().unwrap().as_bytes(),
            &hex::decode(pk["salt_hex"].as_str().unwrap()).unwrap(),
            pk["argon2id_params"]["memory_kib"].as_u64().unwrap() as u32,
            pk["argon2id_params"]["time_cost"].as_u64().unwrap() as u32,
            pk["argon2id_params"]["parallelism"].as_u64().unwrap() as u32,
        ).unwrap();
        assert_eq!(hex::encode(&master), pk["master_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*master, &[], AUTH_SECRET_INFO, 32).unwrap()), pk["auth_secret_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*master, &[], VAULT_KEY_INFO, 32).unwrap()), pk["vault_key_hex"].as_str().unwrap());

        // Argon2id Recovery KDF
        let rk = &v["recovery_kdf"];
        let rmaster = argon2_derive(
            rk["recovery_key_utf8"].as_str().unwrap().as_bytes(),
            &hex::decode(rk["salt_hex"].as_str().unwrap()).unwrap(),
            rk["argon2id_params"]["memory_kib"].as_u64().unwrap() as u32,
            rk["argon2id_params"]["time_cost"].as_u64().unwrap() as u32,
            rk["argon2id_params"]["parallelism"].as_u64().unwrap() as u32,
        ).unwrap();
        assert_eq!(hex::encode(&rmaster), rk["master_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*rmaster, &[], RECOVERY_AUTH_INFO, 32).unwrap()), rk["recovery_auth_secret_hex"].as_str().unwrap());
        assert_eq!(hex::encode(hkdf_sha384(&*rmaster, &[], RECOVERY_VAULT_INFO, 32).unwrap()), rk["recovery_vault_key_hex"].as_str().unwrap());

        // CEK Envelope official cross-language vector (verifies aad || "|" || kem_ct || wrapped_cek)
        let ce = &v["cek_envelope"];
        let ce_unwrapped = unwrap_cek_envelope_core(
            ce["channel_id"].as_str().unwrap().into(),
            ce["epoch"].as_u64().unwrap(),
            ce["sender_device_id"].as_str().unwrap().into(),
            b64_enc(&ik_pub),
            ce["recipient_device_id"].as_str().unwrap().into(),
            b64_enc(&dk_priv),
            b64_enc(&hex::decode(ce["kem_ciphertext_hex"].as_str().unwrap()).unwrap()),
            b64_enc(&hex::decode(ce["wrapped_cek_hex"].as_str().unwrap()).unwrap()),
            b64_enc(&hex::decode(ce["sender_sig_hex"].as_str().unwrap()).unwrap()),
        ).expect("unwrap official cek_envelope vector");
        assert_eq!(b64_dec(&ce_unwrapped).unwrap(), hex::decode(ce["cek_hex"].as_str().unwrap()).unwrap());

        // Message signature framing MUST include '|' separator between aad and nonce||ciphertext
        let rm = &aead["root_message"];
        let rm_aad = hex::decode(rm["aad_hex"].as_str().unwrap()).unwrap();
        let rm_nonce = hex::decode(rm["nonce_hex"].as_str().unwrap()).unwrap();
        let rm_ct = hex::decode(rm["ciphertext_with_tag_hex"].as_str().unwrap()).unwrap();
        let rm_sig = sign_message_core(&ik_priv, &rm_aad, &rm_nonce, &rm_ct).unwrap();
        assert!(verify_message_signature_core(&ik_pub, &rm_aad, &rm_nonce, &rm_ct, &rm_sig));
        let mut with_pipe = Vec::with_capacity(rm_aad.len() + 1 + rm_nonce.len() + rm_ct.len());
        with_pipe.extend_from_slice(&rm_aad);
        with_pipe.push(b'|');
        with_pipe.extend_from_slice(&rm_nonce);
        with_pipe.extend_from_slice(&rm_ct);
        assert!(hybrid_verify(&ik_pub, MSG_SIG_DOMAIN, &with_pipe, &rm_sig));
        let mut without_pipe = Vec::with_capacity(rm_aad.len() + rm_nonce.len() + rm_ct.len());
        without_pipe.extend_from_slice(&rm_aad);
        without_pipe.extend_from_slice(&rm_nonce);
        without_pipe.extend_from_slice(&rm_ct);
        assert!(!hybrid_verify(&ik_pub, MSG_SIG_DOMAIN, &without_pipe, &rm_sig));

        // CEK Envelope wrap/unwrap roundtrip
        let (r_pub, r_priv) = kem_keygen().unwrap();
        let (s_pub, s_priv) = sig_keygen().unwrap();
        let env = wrap_cek_envelope_core(
            "01950000-0000-7000-8000-000000000001".into(),
            1,
            "sender-dev".into(),
            b64_enc(&s_priv),
            "recip-dev".into(),
            b64_enc(&r_pub),
            b64_enc(&cek),
        ).unwrap();
        let unwrapped = unwrap_cek_envelope_core(
            "01950000-0000-7000-8000-000000000001".into(),
            1,
            "sender-dev".into(),
            b64_enc(&s_pub),
            "recip-dev".into(),
            b64_enc(&r_priv),
            env.kem_ciphertext_b64,
            env.wrapped_cek_b64,
            env.sender_sig_b64,
        ).unwrap();
        assert_eq!(b64_dec(&unwrapped).unwrap(), cek);
    }

    #[test]
    fn b64_dec_capped_rejects_oversized_inputs() {
        let ok = b64_enc(&vec![0x42u8; 32]);
        assert_eq!(b64_dec_capped(&ok, 32).unwrap().len(), 32);
        let too_big = b64_enc(&vec![0x42u8; 65]);
        assert!(b64_dec_capped(&too_big, 64).is_err());
        let huge = "A".repeat(1000);
        assert!(b64_dec_capped(&huge, 32).is_err());
    }

    #[test]
    fn verifies_p2p_file_v1_vectors_byte_for_byte() {
        let raw = include_str!("../../../../vectors/p2p_file_v1_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("parse p2p_file_v1_vectors.json");

        // Signal
        let s = &v["signal"];
        let cek = hex::decode(s["cek_hex"].as_str().unwrap()).unwrap();
        let dm_id = s["dm_id"].as_str().unwrap();
        let tx_id = s["transfer_id"].as_str().unwrap();
        let sender_uid = s["sender_user_id"].as_str().unwrap();
        let epoch = s["epoch"].as_u64().unwrap();
        let key = derive_p2p_signal_key(&cek, dm_id, epoch).unwrap();
        assert_eq!(hex::encode(&key), s["signal_key_hex"].as_str().unwrap());
        let aad = build_p2p_signal_aad(dm_id, tx_id, sender_uid, epoch).unwrap();
        assert_eq!(hex::encode(&aad), s["aad_hex"].as_str().unwrap());
        let nonce = hex::decode(s["nonce_hex"].as_str().unwrap()).unwrap();
        let pt = hex::decode(s["plaintext_hex"].as_str().unwrap()).unwrap();
        let ct = aead_encrypt(&key, &nonce, &pt, &aad).unwrap();
        assert_eq!(hex::encode(&ct), s["ciphertext_with_tag_hex"].as_str().unwrap());

        // Official P2P signal signature verification & decryption (verifies aad || "|" || nonce || ciphertext)
        let s_sig = hex::decode(s["sender_sig_hex"].as_str().unwrap()).unwrap();
        let s_pub = hex::decode(s["sender_ik_sig_pub_hex"].as_str().unwrap()).unwrap();
        let dec_sig_pt = decrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id.into(),
            tx_id.into(),
            sender_uid.into(),
            epoch,
            b64_enc(&nonce),
            b64_enc(&ct),
            b64_enc(&s_sig),
            b64_enc(&s_pub),
        ).expect("decrypt and verify official p2p signal vector");
        assert_eq!(b64_dec(&dec_sig_pt).unwrap(), pt);

        // Fresh encrypt/decrypt roundtrip
        let s_priv = hex::decode(s["sender_ik_sig_priv_hex"].as_str().unwrap()).unwrap();
        let fresh_sig = encrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id.into(),
            tx_id.into(),
            sender_uid.into(),
            epoch,
            b64_enc(&pt),
            b64_enc(&s_priv),
            Some(b64_enc(&nonce)),
        ).unwrap();
        let fresh_pt = decrypt_p2p_signal_core(
            b64_enc(&cek),
            dm_id.into(),
            tx_id.into(),
            sender_uid.into(),
            epoch,
            fresh_sig.nonce_b64,
            fresh_sig.ciphertext_b64,
            fresh_sig.sender_sig_b64,
            b64_enc(&s_pub),
        ).unwrap();
        assert_eq!(b64_dec(&fresh_pt).unwrap(), pt);

        // CFP2 Chunks
        let c = &v["chunk_transfer"];
        let c_tx = c["transfer_id"].as_str().unwrap();
        let fkey = hex::decode(c["file_key_hex"].as_str().unwrap()).unwrap();
        for ch in c["chunks"].as_array().unwrap() {
            let idx = ch["chunk_index"].as_u64().unwrap();
            let flags = ch["flags"].as_u64().unwrap() as u8;
            let c_nonce = hex::decode(ch["nonce_hex"].as_str().unwrap()).unwrap();
            let c_pt = hex::decode(ch["plaintext_hex"].as_str().unwrap()).unwrap();
            let frame = encode_p2p_chunk(c_tx, &fkey, idx, &c_pt, flags == 1, Some(&c_nonce)).unwrap();
            assert_eq!(hex::encode(&frame), ch["frame_hex"].as_str().unwrap());
            let (dec_pt, is_fin) = decode_p2p_chunk(c_tx, &fkey, idx, &frame).unwrap();
            assert_eq!(dec_pt, c_pt);
            assert_eq!(is_fin, flags == 1);
        }

        // Attachment
        let att = &v["attachment"];
        let a_ch = att["channel_id"].as_str().unwrap();
        let a_id = att["attachment_id"].as_str().unwrap();
        let a_key = hex::decode(att["file_key_hex"].as_str().unwrap()).unwrap();
        let a_nonce = hex::decode(att["nonce_hex"].as_str().unwrap()).unwrap();
        let a_aad = build_attachment_aad(a_ch, a_id, att["is_preview"].as_bool().unwrap()).unwrap();
        assert_eq!(hex::encode(&a_aad), att["aad_hex"].as_str().unwrap());
        let a_pt = hex::decode(att["plaintext_hex"].as_str().unwrap()).unwrap();
        let a_ct = aead_encrypt(&a_key, &a_nonce, &a_pt, &a_aad).unwrap();
        assert_eq!(hex::encode(&a_ct), att["ciphertext_with_tag_hex"].as_str().unwrap());
        assert_eq!(hex::encode(sha384_bytes(&a_pt)), att["expected_sha384_hex"].as_str().unwrap());
    }

    #[test]
    fn test_pqc_privacy_v1_vectors_byte_for_byte() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/pqc_privacy_v1_vectors.json"
        );
        let raw_json = std::fs::read_to_string(path).expect("read pqc_privacy_v1_vectors.json");
        let v: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        let c = &v["constants"];
        assert_eq!(hex::encode(CF_PAD_MAGIC), c["cf_pad_magic_hex"].as_str().unwrap());
        assert_eq!(CF_PAD_HEADER_LEN, c["cf_pad_header_len"].as_u64().unwrap() as usize);
        assert_eq!(CF_PAD_VERSION, c["cf_pad_version"].as_u64().unwrap() as u8);
        assert_eq!(MAX_MESSAGE_PAD_PLAINTEXT, c["max_message_pad_plaintext"].as_u64().unwrap() as usize);
        assert_eq!(ATTACHMENT_BLOCK_SIZE, c["attachment_block_size"].as_u64().unwrap() as usize);

        for case in v["message_pad_cases"].as_array().unwrap() {
            let raw = if let Some(h) = case["raw_hex"].as_str() {
                hex::decode(h).unwrap()
            } else {
                vec![b'm'; case["raw_len"].as_u64().unwrap() as usize]
            };
            let padded = pad_message_payload(&raw).unwrap();
            assert_eq!(padded.len(), case["bucket_len"].as_u64().unwrap() as usize);
            assert_eq!(hex::encode(sha384_bytes(&raw)), case["raw_sha384"].as_str().unwrap());
            assert_eq!(hex::encode(sha384_bytes(&padded)), case["padded_sha384"].as_str().unwrap());
            if let Some(exp_hex) = case["padded_hex"].as_str() {
                assert_eq!(hex::encode(&padded), exp_hex);
            }
            assert_eq!(unpad_message_payload(&padded).unwrap(), raw);
        }
        assert!(pad_message_payload(&vec![b'm'; MAX_MESSAGE_PAD_PLAINTEXT + 1]).is_err());

        let legacy = hex::decode(v["legacy_passthrough_hex"].as_str().unwrap()).unwrap();
        assert_eq!(unpad_message_payload(&legacy).unwrap(), legacy);

        for bad in v["malformed_message_pad_cases"].as_array().unwrap() {
            let bytes = hex::decode(bad["hex"].as_str().unwrap()).unwrap();
            assert!(
                unpad_message_payload(&bytes).is_err(),
                "expected rejection for malformed case {}",
                bad["label"]
            );
        }

        for case in v["attachment_pad_cases"].as_array().unwrap() {
            let label = case["label"].as_str().unwrap();
            let raw_len = case["raw_len"].as_u64().unwrap() as usize;
            let fill = match label {
                "empty" => 0u8,
                "exact_4096" => b'A',
                "spill_16384" => b'B',
                "exact_65536" => b'C',
                "spill_131072" => b'D',
                "clamped_max" => b'E',
                other => panic!("unexpected attachment case {other}"),
            };
            let raw = vec![fill; raw_len];
            let max_pt = case["max_plaintext_bytes"].as_u64().map(|n| n as usize);
            let padded = pad_attachment_payload(&raw, max_pt).unwrap();
            assert_eq!(padded.len(), case["bucket_len"].as_u64().unwrap() as usize);
            assert_eq!(hex::encode(sha384_bytes(&raw)), case["raw_sha384"].as_str().unwrap());
            assert_eq!(hex::encode(sha384_bytes(&padded)), case["padded_sha384"].as_str().unwrap());
            assert_eq!(unpad_attachment_payload(&padded, max_pt).unwrap(), raw);
        }

        let rt = &v["attachment_pad_roundtrip"];
        let rt_raw = hex::decode(rt["raw_hex"].as_str().unwrap()).unwrap();
        let rt_key = hex::decode(rt["file_key_hex"].as_str().unwrap()).unwrap();
        let rt_nonce = hex::decode(rt["nonce_hex"].as_str().unwrap()).unwrap();
        let rt_aad = build_attachment_aad(
            rt["channel_id"].as_str().unwrap(),
            rt["attachment_id"].as_str().unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(std::str::from_utf8(&rt_aad).unwrap(), rt["aad_utf8"].as_str().unwrap());
        let rt_padded = pad_attachment_payload(&rt_raw, None).unwrap();
        let rt_ct = aead_encrypt(&rt_key, &rt_nonce, &rt_padded, &rt_aad).unwrap();
        assert_eq!(hex::encode(&rt_ct), rt["ciphertext_hex"].as_str().unwrap());
        assert_eq!(hex::encode(sha384_bytes(&rt_raw)), rt["raw_sha384"].as_str().unwrap());
        let rt_dec = aead_decrypt(&rt_key, &rt_nonce, &rt_ct, &rt_aad).unwrap();
        assert_eq!(unpad_attachment_payload(&rt_dec, None).unwrap(), rt_raw);

        let dm = &v["deniable_dm_envelope"];
        let cek = hex::decode(dm["cek_hex"].as_str().unwrap()).unwrap();
        let dm_nonce = hex::decode(dm["nonce_hex"].as_str().unwrap()).unwrap();
        let dm_aad = build_message_aad(
            dm["channel_id"].as_str().unwrap(),
            dm["message_id"].as_str().unwrap(),
            dm["author_id"].as_str().unwrap(),
            dm["epoch"].as_u64().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(std::str::from_utf8(&dm_aad).unwrap(), dm["aad_utf8"].as_str().unwrap());
        let dm_kobj = derive_obj_key(&cek, &dm_nonce, dm["message_id"].as_str().unwrap()).unwrap();
        let dm_raw = dm["raw_plaintext_utf8"].as_str().unwrap().as_bytes();
        let dm_padded = pad_message_payload(dm_raw).unwrap();
        let dm_ct = aead_encrypt(&dm_kobj, &dm_nonce, &dm_padded, &dm_aad).unwrap();
        assert_eq!(hex::encode(&dm_ct), dm["ciphertext_hex"].as_str().unwrap());
        let dm_dec = aead_decrypt(&dm_kobj, &dm_nonce, &dm_ct, &dm_aad).unwrap();
        assert_eq!(unpad_message_payload(&dm_dec).unwrap(), dm_raw);
    }

    #[test]
    fn verifies_mlkem768_and_x25519_primitives() {
        let (ek, dk) = mlkem768_keygen().unwrap();
        assert_eq!(ek.len(), MLKEM768_PUB_LEN);
        assert_eq!(dk.len(), MLKEM768_PRIV_LEN);
        let (ct, ss1) = mlkem768_encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_LEN);
        let ss2 = mlkem768_decapsulate(&dk, &ct).unwrap();
        assert_eq!(ss1, ss2);

        let (a_pub, a_priv) = x25519_keygen().unwrap();
        let (b_pub, b_priv) = x25519_keygen().unwrap();
        assert_eq!(x25519_dh(&a_priv, &b_pub).unwrap(), x25519_dh(&b_priv, &a_pub).unwrap());
        assert!(x25519_dh(&a_priv, &[0u8; 32]).is_err());
    }

    #[test]
    fn verifies_pqc_ratchet_v1_vectors_byte_for_byte() {
        let raw = include_str!("../../../../vectors/pqc_ratchet_v1_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("parse pqc_ratchet_v1_vectors.json");

        // Constants
        let c = &v["constants"];
        assert_eq!(c["sender_chain_init_prefix_utf8"].as_str().unwrap(), "campfire-sender-chain-v1|");
        assert_eq!(c["msg_ratchet_step_info_utf8"].as_str().unwrap(), "campfire-msg-ratchet-v1");
        assert_eq!(c["msg_ratchet_aad_prefix_utf8"].as_str().unwrap(), "campfire-msg-ratchet-aad-v1|");
        assert_eq!(c["max_skipped_chain_keys"].as_u64().unwrap(), 256);
        assert_eq!(c["prekey_sig_domain_utf8"].as_str().unwrap(), "campfire-prekey-sig-v1|");
        assert_eq!(c["pqxdh_salt_utf8"].as_str().unwrap(), "campfire-pqxdh-v1");
        assert_eq!(c["spqr_dh_ratchet_info_utf8"].as_str().unwrap(), "campfire-dm-dh-ratchet-v1");
        assert_eq!(c["spqr_pq_ratchet_info_utf8"].as_str().unwrap(), "campfire-dm-pq-ratchet-v1");
        assert_eq!(c["spqr_chain_step_info_utf8"].as_str().unwrap(), "campfire-dm-chain-v1");
        assert_eq!(c["spqr_kem_interval"].as_u64().unwrap(), 16);

        // Sender chain init
        let sci = &v["sender_chain_init"];
        let sci_cek = hex::decode(sci["cek_hex"].as_str().unwrap()).unwrap();
        let sci_info = format!(
            "{}{}|{}|{}",
            c["sender_chain_init_prefix_utf8"].as_str().unwrap(),
            sci["channel_id"].as_str().unwrap().to_lowercase(),
            sci["epoch"].as_u64().unwrap(),
            sci["sender_device_id"].as_str().unwrap().to_lowercase(),
        );
        assert_eq!(hex::encode(sci_info.as_bytes()), sci["expected_info_hex"].as_str().unwrap());
        let mut ck = hkdf_sha384(&sci_cek, &[], sci_info.as_bytes(), 32).unwrap();
        assert_eq!(hex::encode(&ck), sci["expected_chain_key_0_hex"].as_str().unwrap());

        // Sender chain steps
        let step_info = c["msg_ratchet_step_info_utf8"].as_str().unwrap().as_bytes();
        for step in v["msg_ratchet_steps"].as_array().unwrap() {
            assert_eq!(hex::encode(&ck), step["input_chain_key_hex"].as_str().unwrap());
            let okm = hkdf_sha384(&ck, &[], step_info, 64).unwrap();
            assert_eq!(hex::encode(&okm[..32]), step["next_chain_key_hex"].as_str().unwrap());
            assert_eq!(hex::encode(&okm[32..64]), step["message_key_hex"].as_str().unwrap());
            ck = okm[..32].to_vec();
        }

        // Message ratchet AAD
        let aad_v = &v["msg_ratchet_aad"];
        let aad_with = format!(
            "{}{}|{}|{}|{}|{}|{}|{}",
            c["msg_ratchet_aad_prefix_utf8"].as_str().unwrap(),
            aad_v["channel_id"].as_str().unwrap().to_lowercase(),
            aad_v["obj_uuid"].as_str().unwrap().to_lowercase(),
            aad_v["author_id"].as_str().unwrap().to_lowercase(),
            aad_v["epoch"].as_u64().unwrap(),
            aad_v["sender_device_id"].as_str().unwrap().to_lowercase(),
            aad_v["chain_index"].as_u64().unwrap(),
            aad_v["reply_to_id"].as_str().unwrap().to_lowercase(),
        );
        assert_eq!(aad_with, aad_v["expected_utf8"].as_str().unwrap());
        assert_eq!(hex::encode(aad_with.as_bytes()), aad_v["expected_hex"].as_str().unwrap());
        let aad_no_rep = format!(
            "{}{}|{}|{}|{}|{}|{}|",
            c["msg_ratchet_aad_prefix_utf8"].as_str().unwrap(),
            aad_v["channel_id"].as_str().unwrap().to_lowercase(),
            aad_v["obj_uuid"].as_str().unwrap().to_lowercase(),
            aad_v["author_id"].as_str().unwrap().to_lowercase(),
            aad_v["epoch"].as_u64().unwrap(),
            aad_v["sender_device_id"].as_str().unwrap().to_lowercase(),
            aad_v["chain_index"].as_u64().unwrap(),
        );
        assert_eq!(aad_no_rep, aad_v["expected_no_reply_utf8"].as_str().unwrap());
        assert_eq!(hex::encode(aad_no_rep.as_bytes()), aad_v["expected_no_reply_hex"].as_str().unwrap());

        // Prekey signature payload
        let pk = &v["prekey_sig_payload"];
        let spk_priv: [u8; 32] = hex::decode(pk["spk_x25519_priv_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let spk_pub = X25519Public::from(&X25519Secret::from(spk_priv));
        assert_eq!(hex::encode(spk_pub.as_bytes()), pk["spk_x25519_pub_hex"].as_str().unwrap());
        let mut pk_payload = format!(
            "{}|{}|",
            pk["device_id"].as_str().unwrap().to_lowercase(),
            pk["signed_prekey_id"].as_u64().unwrap(),
        )
        .into_bytes();
        pk_payload.extend_from_slice(spk_pub.as_bytes());
        pk_payload.extend_from_slice(&hex::decode(pk["spk_mlkem_pub_hex"].as_str().unwrap()).unwrap());
        assert_eq!(hex::encode(&pk_payload), pk["expected_payload_hex"].as_str().unwrap());
        let mut pk_sign_in = c["prekey_sig_domain_utf8"].as_str().unwrap().as_bytes().to_vec();
        pk_sign_in.extend_from_slice(&pk_payload);
        assert_eq!(hex::encode(&pk_sign_in), pk["expected_signing_input_hex"].as_str().unwrap());

        // PQXDH shared secret derivation (without & with OPK)
        let pqv = &v["pqxdh_sk"];
        let init_ik_priv = hex::decode(pqv["init_ik_x25519_priv_hex"].as_str().unwrap()).unwrap();
        let init_ek_priv = hex::decode(pqv["init_ek_x25519_priv_hex"].as_str().unwrap()).unwrap();
        let resp_spk_pub = hex::decode(pqv["resp_spk_x25519_pub_hex"].as_str().unwrap()).unwrap();
        let resp_opk_pub = hex::decode(pqv["resp_opk_x25519_pub_hex"].as_str().unwrap()).unwrap();
        let dh_ek_spk = x25519_dh(&init_ek_priv, &resp_spk_pub).unwrap();
        let dh_ik_spk = x25519_dh(&init_ik_priv, &resp_spk_pub).unwrap();
        let dh_ek_opk = x25519_dh(&init_ek_priv, &resp_opk_pub).unwrap();
        assert_eq!(hex::encode(&dh_ek_spk), pqv["dh_ek_spk_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&dh_ik_spk), pqv["dh_ik_spk_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&dh_ek_opk), pqv["dh_ek_opk_hex"].as_str().unwrap());

        let kem_ss_spk = hex::decode(pqv["kem_ss_spk_hex"].as_str().unwrap()).unwrap();
        let kem_ss_opk = hex::decode(pqv["kem_ss_opk_hex"].as_str().unwrap()).unwrap();
        let pqxdh_info = format!(
            "{}|{}|{}",
            pqv["dm_id"].as_str().unwrap().to_lowercase(),
            pqv["init_device_id"].as_str().unwrap().to_lowercase(),
            pqv["resp_device_id"].as_str().unwrap().to_lowercase(),
        );
        assert_eq!(hex::encode(pqxdh_info.as_bytes()), pqv["expected_info_hex"].as_str().unwrap());
        let pqxdh_salt = c["pqxdh_salt_utf8"].as_str().unwrap().as_bytes();

        let mut ikm_no_opk = Vec::with_capacity(96);
        ikm_no_opk.extend_from_slice(&dh_ek_spk);
        ikm_no_opk.extend_from_slice(&dh_ik_spk);
        ikm_no_opk.extend_from_slice(&kem_ss_spk);
        let sk_no_opk = hkdf_sha384(&ikm_no_opk, pqxdh_salt, pqxdh_info.as_bytes(), 32).unwrap();
        assert_eq!(hex::encode(&sk_no_opk), pqv["expected_sk_without_opk_hex"].as_str().unwrap());

        let mut ikm_opk = ikm_no_opk.clone();
        ikm_opk.extend_from_slice(&dh_ek_opk);
        ikm_opk.extend_from_slice(&kem_ss_opk);
        let sk_opk = hkdf_sha384(&ikm_opk, pqxdh_salt, pqxdh_info.as_bytes(), 32).unwrap();
        assert_eq!(hex::encode(&sk_opk), pqv["expected_sk_with_opk_hex"].as_str().unwrap());

        // SPQR DH ratchet step
        let sdh = &v["spqr_dh_ratchet_step"];
        let dh_rk = hex::decode(sdh["root_key_hex"].as_str().unwrap()).unwrap();
        let l_priv = hex::decode(sdh["local_x25519_priv_hex"].as_str().unwrap()).unwrap();
        let r_pub = hex::decode(sdh["remote_x25519_pub_hex"].as_str().unwrap()).unwrap();
        let dh_ss = x25519_dh(&l_priv, &r_pub).unwrap();
        assert_eq!(hex::encode(&dh_ss), sdh["x25519_dh_hex"].as_str().unwrap());
        let mut dh_ikm = Vec::with_capacity(64);
        dh_ikm.extend_from_slice(&dh_rk);
        dh_ikm.extend_from_slice(&dh_ss);
        let dh_okm = hkdf_sha384(
            &dh_ikm,
            &[],
            c["spqr_dh_ratchet_info_utf8"].as_str().unwrap().as_bytes(),
            64,
        )
        .unwrap();
        assert_eq!(hex::encode(&dh_okm[..32]), sdh["expected_next_root_key_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&dh_okm[32..64]), sdh["expected_new_chain_key_hex"].as_str().unwrap());

        // SPQR PQ ratchet step
        let spq = &v["spqr_pq_ratchet_step"];
        let pq_rk = hex::decode(spq["root_key_hex"].as_str().unwrap()).unwrap();
        let kem_ss = hex::decode(spq["kem_ss_hex"].as_str().unwrap()).unwrap();
        let mut pq_ikm = Vec::with_capacity(64);
        pq_ikm.extend_from_slice(&pq_rk);
        pq_ikm.extend_from_slice(&kem_ss);
        let pq_okm = hkdf_sha384(
            &pq_ikm,
            &[],
            c["spqr_pq_ratchet_info_utf8"].as_str().unwrap().as_bytes(),
            64,
        )
        .unwrap();
        assert_eq!(hex::encode(&pq_okm[..32]), spq["expected_next_root_key_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&pq_okm[32..64]), spq["expected_new_chain_key_hex"].as_str().unwrap());

        // SPQR chain step
        let sch = &v["spqr_chain_step"];
        let ch_in = hex::decode(sch["chain_key_hex"].as_str().unwrap()).unwrap();
        let ch_okm = hkdf_sha384(
            &ch_in,
            &[],
            c["spqr_chain_step_info_utf8"].as_str().unwrap().as_bytes(),
            64,
        )
        .unwrap();
        assert_eq!(hex::encode(&ch_okm[..32]), sch["expected_next_chain_key_hex"].as_str().unwrap());
        assert_eq!(hex::encode(&ch_okm[32..64]), sch["expected_message_key_hex"].as_str().unwrap());
    }

    #[test]
    fn verifies_pqc_scale_v2_vectors_byte_for_byte() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/pqc_scale_v2_vectors.json"
        );
        let raw_json = std::fs::read_to_string(path).expect("read pqc_scale_v2_vectors.json");
        let v: Value = serde_json::from_str(&raw_json).expect("parse pqc_scale_v2_vectors.json");
        let c = &v["constants"];

        // 1. Merkle-batch CEK signing & proof verification
        let mb = &v["merkle_batch"];
        let leaf_dom = c["cek_merkle_leaf_domain"].as_str().unwrap().as_bytes();
        let node_dom = c["cek_merkle_node_domain"].as_str().unwrap().as_bytes();
        let batch_sig_dom = c["cek_merkle_batch_sig_domain"].as_str().unwrap().as_bytes();
        let mb_ch = mb["channel_id"].as_str().unwrap();
        let mb_ep = mb["epoch"].as_u64().unwrap();
        let mb_sdev = mb["sender_device_id"].as_str().unwrap();
        let mb_leaf_count = mb["leaf_count"].as_u64().unwrap() as u32;
        let mb_root = hex::decode(mb["merkle_root_hex"].as_str().unwrap()).unwrap();
        let mb_pub = b64_dec(mb["sender_ik_sig_pub_b64"].as_str().unwrap()).unwrap();
        let mb_sig = b64_dec(mb["batch_sig_b64"].as_str().unwrap()).unwrap();

        let verify_proof = |leaf: &[u8], proof: &[Value]| -> Vec<u8> {
            let mut acc = leaf.to_vec();
            for step in proof {
                let sib = hex::decode(step["hash"].as_str().unwrap()).unwrap();
                let side = step["side"].as_str().unwrap();
                let mut h = Sha384::new();
                h.update(node_dom);
                if side == "L" {
                    h.update(&sib);
                    h.update(&acc);
                } else {
                    h.update(&acc);
                    h.update(&sib);
                }
                acc = h.finalize().to_vec();
            }
            acc
        };

        for env in mb["envelopes"].as_array().unwrap() {
            let rdev = env["recipient_device_id"].as_str().unwrap();
            let kem_ct = b64_dec(env["kem_ciphertext_b64"].as_str().unwrap()).unwrap();
            let wrapped = b64_dec(env["wrapped_cek_b64"].as_str().unwrap()).unwrap();
            let aad = build_cek_env_aad(mb_ch, mb_ep, mb_sdev, rdev).unwrap();
            let mut sig_payload = Vec::with_capacity(aad.len() + 1 + kem_ct.len() + wrapped.len());
            sig_payload.extend_from_slice(&aad);
            sig_payload.push(b'|');
            sig_payload.extend_from_slice(&kem_ct);
            sig_payload.extend_from_slice(&wrapped);

            let mut lh = Sha384::new();
            lh.update(leaf_dom);
            lh.update(&sig_payload);
            let leaf = lh.finalize().to_vec();
            assert_eq!(hex::encode(&leaf), env["leaf_hash_hex"].as_str().unwrap());
            assert_eq!(verify_proof(&leaf, env["merkle_proof"].as_array().unwrap()), mb_root);
        }

        let tampered_idx = mb["tampered_proof_envelope_index"].as_u64().unwrap() as usize;
        let tampered_leaf = hex::decode(
            mb["envelopes"][tampered_idx]["leaf_hash_hex"].as_str().unwrap(),
        )
        .unwrap();
        assert_ne!(
            verify_proof(&tampered_leaf, mb["tampered_proof"].as_array().unwrap()),
            mb_root
        );

        let uuid_bytes = |u: &str| -> [u8; 16] {
            let h = u.replace('-', "");
            hex::decode(h).unwrap().try_into().unwrap()
        };
        let mut root_payload = Vec::with_capacity(92);
        root_payload.extend_from_slice(&uuid_bytes(mb_ch));
        root_payload.extend_from_slice(&mb_ep.to_be_bytes());
        root_payload.extend_from_slice(&uuid_bytes(mb_sdev));
        root_payload.extend_from_slice(&mb_root);
        root_payload.extend_from_slice(&mb_leaf_count.to_be_bytes());
        assert_eq!(hex::encode(&root_payload), mb["root_sig_payload_hex"].as_str().unwrap());
        assert!(hybrid_verify(&mb_pub, batch_sig_dom, &root_payload, &mb_sig));
        assert!(!hybrid_verify(&mb_pub, MSG_SIG_DOMAIN, &root_payload, &mb_sig));

        // 2. Hybrid PQ-TreeKEM v2 commit signature & path/CEK derivation
        let tk = &v["treekem_v2"];
        let tk_pub = b64_dec(tk["sender_ik_sig_pub_b64"].as_str().unwrap()).unwrap();
        let tk_payload = b64_dec(tk["canonical_sig_payload_b64"].as_str().unwrap()).unwrap();
        let tk_ch = tk["channel_id"].as_str().unwrap();
        let tk_ep = tk["epoch"].as_u64().unwrap();
        let cp = &tk["commit_payload"];
        let tk_sig = b64_dec(cp["sender_sig_b64"].as_str().unwrap()).unwrap();
        let tk_sig_dom = c["treekem_commit_sig_domain"].as_str().unwrap().as_bytes();
        assert!(hybrid_verify(&tk_pub, tk_sig_dom, &tk_payload, &tk_sig));
        assert!(!hybrid_verify(&tk_pub, MSG_SIG_DOMAIN, &tk_payload, &tk_sig));

        let tk_wrap_info = c["treekem_wrap_info"].as_str().unwrap().as_bytes();
        let tk_wrap_aad_pfx = c["treekem_wrap_aad_prefix"].as_str().unwrap().as_bytes();
        let tk_path_info = c["treekem_path_info"].as_str().unwrap().as_bytes();
        let tk_cek_info = c["treekem_cek_info"].as_str().unwrap().as_bytes();
        let tk_node_priv_info = c["treekem_node_priv_info"].as_str().unwrap().as_bytes();
        let tk_node_priv_aad_pfx = c["treekem_node_priv_aad_prefix"].as_str().unwrap().as_bytes();

        // Derive CEK from copath ciphertext (u=0, target=2), (u=1, target=9), and (u=3, target=8)
        let expected_cek = hex::decode(tk["expected_cek_hex"].as_str().unwrap()).unwrap();
        let init_privs = tk["initial_node_privs_b64"].as_object().unwrap();
        let updated = cp["updated_nodes"].as_array().unwrap();
        for cpe in cp["copath_ciphertexts"].as_array().unwrap() {
            let u = cpe["node_idx"].as_u64().unwrap();
            let target = cpe["target_node_idx"].as_u64().unwrap();
            let target_priv = b64_dec(init_privs[&target.to_string()].as_str().unwrap()).unwrap();
            let kem_ct = b64_dec(cpe["kem_ciphertext_b64"].as_str().unwrap()).unwrap();
            let wrapped = b64_dec(cpe["wrapped_path_secret_b64"].as_str().unwrap()).unwrap();
            let ss = kem_decapsulate(&target_priv, &kem_ct).unwrap();
            let wrap_key = hkdf_sha384(&ss, &[], tk_wrap_info, 32).unwrap();
            let mut wrap_aad = tk_wrap_aad_pfx.to_vec();
            wrap_aad.extend_from_slice(format!("{tk_ch}|{tk_ep}|{u}|{target}").as_bytes());
            let mut cur_secret = aead_decrypt(&wrap_key, &wrapped[..12], &wrapped[12..], &wrap_aad).unwrap();

            let mut cur_node = u;
            loop {
                if let Some(upd) = updated.iter().find(|n| n["node_idx"].as_u64().unwrap() == cur_node) {
                    let enc_priv = b64_dec(upd["encrypted_node_priv_b64"].as_str().unwrap()).unwrap();
                    let node_pub = b64_dec(upd["node_pub_b64"].as_str().unwrap()).unwrap();
                    let priv_key = hkdf_sha384(&cur_secret, &[], tk_node_priv_info, 32).unwrap();
                    let mut p_aad = tk_node_priv_aad_pfx.to_vec();
                    p_aad.extend_from_slice(format!("{tk_ch}|{tk_ep}|{cur_node}").as_bytes());
                    let dec_priv = aead_decrypt(&priv_key, &enc_priv[..12], &enc_priv[12..], &p_aad).unwrap();
                    assert_eq!(kem_public_from_private(&dec_priv).unwrap(), node_pub);
                }
                if cur_node == 0 {
                    break;
                }
                cur_node = (cur_node - 1) / 2;
                let mut next_info = tk_path_info.to_vec();
                next_info.extend_from_slice(format!("{tk_ch}|{tk_ep}|{cur_node}").as_bytes());
                cur_secret = hkdf_sha384(&cur_secret, &[], &next_info, 32).unwrap();
            }
            let mut cek_info = tk_cek_info.to_vec();
            cek_info.extend_from_slice(format!("{tk_ch}|{tk_ep}").as_bytes());
            let cek = hkdf_sha384(&cur_secret, &[], &cek_info, 32).unwrap();
            assert_eq!(cek, expected_cek);
        }
    }

    #[test]
    fn verifies_pqc_immortal_v1_vectors_byte_for_byte() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/pqc_immortal_v1_vectors.json"
        );
        let raw_json = std::fs::read_to_string(path).expect("read pqc_immortal_v1_vectors.json");
        let v: Value = serde_json::from_str(&raw_json).expect("parse pqc_immortal_v1_vectors.json");
        let c = &v["constants"];
        assert_eq!(
            std::str::from_utf8(COMMUNITY_ROOT_DOMAIN).unwrap(),
            c["community_root_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            std::str::from_utf8(COMMUNITY_MIGRATION_SIG_DOMAIN).unwrap(),
            c["community_migration_sig_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            std::str::from_utf8(COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN).unwrap(),
            c["community_quorum_update_sig_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            std::str::from_utf8(REPLICATION_LOG_SIG_DOMAIN).unwrap(),
            c["replication_log_sig_domain_utf8"].as_str().unwrap()
        );
        assert_eq!(
            REPLICATION_LOG_GENESIS_PREV_HASH,
            c["replication_log_genesis_prev_hash"].as_str().unwrap()
        );

        let stewards = &v["stewards"];
        let threshold = v["threshold"].as_u64().unwrap() as usize;
        let expected_cid = v["community_id"].as_str().unwrap();
        let fps: Vec<String> = stewards
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["steward_sig_fp"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(compute_community_id(threshold, &fps).unwrap(), expected_cid);

        // 1. Valid migration cert
        let opts = VerifyMigrationCertOptionsDto {
            expected_community_id: Some(expected_cid.to_string()),
            expected_old_domain: Some("old.campfire.example".to_string()),
            expected_threshold: Some(threshold as u64),
            prev_seq: Some(0),
            allow_loopback_http: false,
        };
        let ok_cert = verify_migration_cert(&v["migration_cert_valid"], stewards, &opts).unwrap();
        assert_eq!(ok_cert["valid"], Value::Bool(true));
        assert_eq!(ok_cert["valid_signers"].as_array().unwrap().len(), 2);

        // 2. Tampered payload rejected
        assert!(verify_migration_cert(&v["migration_cert_tampered_payload"], stewards, &opts).is_err());

        // 3. Insufficient quorum rejected
        assert!(verify_migration_cert(&v["migration_cert_insufficient_quorum"], stewards, &opts).is_err());

        // 4. Duplicate steward rejected
        assert!(verify_migration_cert(&v["migration_cert_duplicate_steward"], stewards, &opts).is_err());

        // 5. Quorum update valid
        let ok_upd = verify_quorum_update(
            &v["quorum_update_valid"],
            stewards,
            threshold,
            Some(0),
            Some(expected_cid),
        )
        .unwrap();
        assert_eq!(ok_upd["valid"], Value::Bool(true));
        assert_eq!(ok_upd["valid_signers"].as_array().unwrap().len(), 2);

        // 6. 3-entry replication log SHA-384 hash-chain + signature valid
        let server_pub = b64_dec(v["server_identity"]["server_sig_pub_b64"].as_str().unwrap()).unwrap();
        let rep_entries = v["replication_log"].as_array().unwrap();
        assert_eq!(rep_entries.len(), 3);
        let (count, last_seq, _last_hash) =
            verify_replication_log_chain(rep_entries, &server_pub, None, None).unwrap();
        assert_eq!(count, 3);
        assert_eq!(last_seq, Some(3));

        // Tampered replication log entry fails
        let mut tampered_rep = rep_entries.clone();
        tampered_rep[1]["entity_id"] = Value::String("tampered-id".into());
        assert!(verify_replication_log_chain(&tampered_rep, &server_pub, None, None).is_err());
    }

    #[test]
    fn batch_verify_messages_mixed_valid_and_tampered() {
        let (pub_k, priv_k) = sig_keygen().unwrap();
        let pub_b64 = b64_enc(&pub_k);
        let count = 120usize;
        let mut items = Vec::with_capacity(count);
        let mut expected = Vec::with_capacity(count);
        for i in 0..count {
            let aad = format!("ch|m-{i}|alice|1").into_bytes();
            let nonce = vec![i as u8; AES256GCM_NONCE_LEN];
            let ct = format!("ciphertext-payload-{i}").into_bytes();
            let mut sig = sign_message_core(&priv_k, &aad, &nonce, &ct).unwrap();
            let valid = i % 3 != 1;
            if !valid {
                let last = sig.len() - 1;
                sig[last] ^= 0x5a;
            }
            items.push(BatchVerifyItemDto {
                pub_b64: pub_b64.clone(),
                aad_b64: b64_enc(&aad),
                nonce_b64: b64_enc(&nonce),
                ciphertext_b64: b64_enc(&ct),
                sig_b64: b64_enc(&sig),
            });
            expected.push(valid);
        }
        let results = batch_verify_messages_core(&items).unwrap();
        assert_eq!(results, expected);

        assert!(batch_verify_messages_core(&[]).unwrap().is_empty());
        let too_many: Vec<BatchVerifyItemDto> = std::iter::repeat_with(|| items[0].clone())
            .take(MAX_BATCH_VERIFY_ITEMS + 1)
            .collect();
        assert!(batch_verify_messages_core(&too_many).is_err());
    }

    #[test]
    fn batch_decrypt_messages_resolves_handles_per_epoch_and_isolates_errors() {
        let reg = KeyHandleRegistry::new();
        let cek1_raw = random_bytes_vec(AES256GCM_KEY_LEN).unwrap();
        let cek2_raw = random_bytes_vec(AES256GCM_KEY_LEN).unwrap();
        let cek1_h = b64_enc(&reg.insert_sym32(&cek1_raw).unwrap());
        let cek2_h = b64_enc(&reg.insert_sym32(&cek2_raw).unwrap());

        let make_item = |cek: &[u8], ch: &str, id: &str, ep: u64, pt: &[u8], tamper: bool| {
            let nonce = random_bytes_vec(AES256GCM_NONCE_LEN).unwrap();
            let k_obj = derive_obj_key(cek, &nonce, id).unwrap();
            let aad = build_message_aad(ch, id, "alice", ep, None).unwrap();
            let mut ct = aead_encrypt(&k_obj, &nonce, pt, &aad).unwrap();
            if tamper {
                let last = ct.len() - 1;
                ct[last] ^= 0xff;
            }
            BatchDecryptItemDto {
                channel_id: ch.to_string(),
                obj_uuid: id.to_string(),
                author_id: "alice".to_string(),
                epoch: ep,
                nonce_b64: b64_enc(&nonce),
                ciphertext_b64: b64_enc(&ct),
                reply_to_id: None,
            }
        };

        let keys = vec![
            BatchDecryptKeyEntryDto {
                channel_id: "chan-a".into(),
                epoch: 1,
                cek_b64: cek1_h,
            },
            BatchDecryptKeyEntryDto {
                channel_id: "chan-a".into(),
                epoch: 2,
                cek_b64: cek2_h,
            },
        ];
        let items = vec![
            make_item(&cek1_raw, "CHAN-A", "m1", 1, b"epoch-one-ok", false),
            make_item(&cek2_raw, "chan-a", "m2", 2, b"epoch-two-tampered", true),
            make_item(&cek2_raw, "chan-a", "m3", 2, b"epoch-two-ok", false),
            make_item(&cek1_raw, "chan-a", "m4", 99, b"missing-key", false),
        ];

        let frame = batch_decrypt_messages_core(&reg, &keys, &items).unwrap();
        let count = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(count, 4);

        let mut cursor = 4usize;
        let mut decoded = Vec::with_capacity(count);
        for _ in 0..count {
            let status = frame[cursor];
            let len = u32::from_be_bytes([
                frame[cursor + 1],
                frame[cursor + 2],
                frame[cursor + 3],
                frame[cursor + 4],
            ]) as usize;
            cursor += 5;
            let bytes = frame[cursor..cursor + len].to_vec();
            cursor += len;
            decoded.push((status, bytes));
        }
        assert_eq!(cursor, frame.len());
        assert_eq!(decoded[0].0, 1);
        assert_eq!(decoded[0].1, b"epoch-one-ok");
        assert_eq!(decoded[1].0, 0); // tampered item fails independently
        assert_eq!(decoded[2].0, 1);
        assert_eq!(decoded[2].1, b"epoch-two-ok");
        assert_eq!(decoded[3].0, 0); // missing key fails independently

        // Empty batch returns [0,0,0,0].
        assert_eq!(
            batch_decrypt_messages_core(&reg, &[], &[]).unwrap(),
            vec![0, 0, 0, 0]
        );

        // Over-cap batch rejected.
        let too_many: Vec<BatchDecryptItemDto> = std::iter::repeat_with(|| items[0].clone())
            .take(MAX_BATCH_DECRYPT_ITEMS + 1)
            .collect();
        assert!(batch_decrypt_messages_core(&reg, &keys, &too_many).is_err());
    }

    #[test]
    fn legacy_empty_aad_fallback_is_disabled_by_default() {
        let key = random_bytes_vec(AES256GCM_KEY_LEN).unwrap();
        let nonce = random_bytes_vec(AES256GCM_NONCE_LEN).unwrap();
        let aad = b"vault-aad-v1";
        let pt = b"secret-vault-payload";
        let ct = aead_encrypt(&key, &nonce, pt, &[]).unwrap();
        let mut blob = nonce.clone();
        blob.extend_from_slice(&ct);

        // Default (false) must reject stripped/empty AAD fallback.
        assert!(unwrap_vault_bytes(&key, &blob, aad, false).is_err());
        // Explicit opt-in allows legacy empty-AAD blobs.
        assert_eq!(unwrap_vault_bytes(&key, &blob, aad, true).unwrap(), pt);

        // Same for device label decryption.
        let label_pt = b"Linux Laptop";
        let label_ct = aead_encrypt(&key, &nonce, label_pt, &[]).unwrap();
        let mut label_blob = nonce;
        label_blob.extend_from_slice(&label_ct);
        assert!(decrypt_device_label_bytes(&key, "dev-1", &label_blob, false).is_err());
        assert_eq!(
            decrypt_device_label_bytes(&key, "dev-1", &label_blob, true).unwrap(),
            "Linux Laptop"
        );
    }

    #[test]
    fn key_handle_registry_lifecycle_kind_checks_and_vault_account_sealing() {
        let reg = KeyHandleRegistry::new();
        let (sig_pub, sig_priv) = sig_keygen().unwrap();
        let (kem_pub, kem_priv) = kem_keygen().unwrap();
        let cek = random_bytes_vec(AES256GCM_KEY_LEN).unwrap();

        let sig_h = reg.insert_sig_priv(sig_priv.clone()).unwrap();
        let kem_h = reg.insert_kem_priv(kem_priv.clone()).unwrap();
        let cek_h = reg.insert_sym32(&cek).unwrap();
        assert!(is_handle_bytes(&sig_h));
        assert_eq!(sig_h.len(), CFKH_HANDLE_LEN);
        assert_eq!(reg.len(), 3);

        // Wrong-kind handle lookups must fail closed.
        assert!(reg.resolve_kem_priv_bytes(&sig_h).is_err());
        assert!(reg.resolve_sym32_bytes(&kem_h).is_err());
        assert!(reg.resolve_sig_priv_bytes(&cek_h).is_err());

        // Matching lookups return exact real keys.
        assert_eq!(*reg.resolve_sig_priv_bytes(&sig_h).unwrap(), sig_priv);
        assert_eq!(sig_public_from_private(&reg.resolve_sig_priv_bytes(&sig_h).unwrap()).unwrap(), sig_pub);
        assert_eq!(kem_public_from_private(&reg.resolve_kem_priv_bytes(&kem_h).unwrap()).unwrap(), kem_pub);
        assert_eq!(*reg.resolve_sym32_bytes(&cek_h).unwrap(), cek);

        // Seal/unseal account JSON payload.
        let raw_acc = serde_json::json!({
            "ik_sig_priv_b64": b64_enc(&sig_priv),
            "dk_kem_priv_b64": b64_enc(&kem_priv),
            "cek_keyring": { "ch1:1": b64_enc(&cek) }
        })
        .to_string();
        let reg2 = KeyHandleRegistry::new();
        let sealed = reg2.seal_account_payload_json(&raw_acc).unwrap();
        let sv: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        assert!(is_handle_b64(sv["ik_sig_priv_b64"].as_str().unwrap()));
        assert!(is_handle_b64(sv["dk_kem_priv_b64"].as_str().unwrap()));
        assert!(is_handle_b64(sv["cek_keyring"]["ch1:1"].as_str().unwrap()));
        assert_ne!(sv["ik_sig_priv_b64"].as_str().unwrap(), b64_enc(&sig_priv));
        let unsealed = reg2.unseal_account_payload_json(&sealed).unwrap();
        let uv: serde_json::Value = serde_json::from_str(&unsealed).unwrap();
        assert_eq!(uv["ik_sig_priv_b64"].as_str().unwrap(), b64_enc(&sig_priv));
        assert_eq!(uv["dk_kem_priv_b64"].as_str().unwrap(), b64_enc(&kem_priv));
        assert_eq!(uv["cek_keyring"]["ch1:1"].as_str().unwrap(), b64_enc(&cek));

        // Re-sealing the same account payload deduplicates handles and keeps count stable.
        let count_before = reg2.len();
        let sealed_again = reg2.seal_account_payload_json(&raw_acc).unwrap();
        assert_eq!(reg2.len(), count_before);
        let sv2: serde_json::Value = serde_json::from_str(&sealed_again).unwrap();
        assert_eq!(sv2["ik_sig_priv_b64"], sv["ik_sig_priv_b64"]);

        // Account-sealed handles must NOT be exportable to vault backups (prevents exfiltration oracle).
        assert!(KeyHandleRegistry::vault_json_contains_handles(sealed.as_bytes()));
        assert!(reg2.unseal_vault_json(sealed.as_bytes()).is_err());

        // Vault wrap key handle check & HKDF kind restriction.
        let wrap_h = reg2.insert_vault_wrap_key(&cek).unwrap();
        let wrap_b64 = b64_enc(&wrap_h);
        assert!(reg2.resolve_vault_wrap_key_b64(&b64_enc(&cek)).is_err());
        assert!(reg2.resolve_vault_wrap_key_b64(&sv["cek_keyring"]["ch1:1"].as_str().unwrap()).is_err());
        assert_eq!(*reg2.resolve_vault_wrap_key_b64(&wrap_b64).unwrap(), cek);
        assert!(reg2.resolve_hkdf_ikm_b64(&b64_enc(&sig_h), 64).is_err());
        assert!(reg2.resolve_hkdf_ikm_b64(&wrap_b64, 64).is_err());

        // Seal/unseal vault JSON on a fresh registry (vault-exportable handles).
        let reg3 = KeyHandleRegistry::new();
        let vault_raw = serde_json::json!({
            "ik_sig_priv_b64": b64_enc(&sig_priv),
            "dk_kem_priv_b64": b64_enc(&kem_priv),
        })
        .to_string();
        let v_sealed = reg3.seal_vault_json(vault_raw.as_bytes()).unwrap();
        let v_unsealed = reg3.unseal_vault_json(&v_sealed).unwrap();
        let vuv: serde_json::Value = serde_json::from_slice(&v_unsealed).unwrap();
        assert_eq!(vuv["ik_sig_priv_b64"].as_str().unwrap(), b64_enc(&sig_priv));

        // Release and clear_all invalidate handles immediately.
        assert!(reg.release_bytes(&cek_h).unwrap());
        assert!(!reg.release_bytes(&cek_h).unwrap());
        assert!(reg.resolve_sym32_bytes(&cek_h).is_err());
        reg.clear_all();
        assert!(reg.is_empty());
        assert!(reg.resolve_sig_priv_bytes(&sig_h).is_err());
    }

    #[test]
    fn verifies_pqc_constellation_v1_vectors() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let raw = include_str!("../../../../vectors/pqc_constellation_v1_vectors.json");
        let v: Value = serde_json::from_str(raw).expect("parse pqc_constellation_v1_vectors.json");
        let now = v["now"].as_i64().unwrap();

        assert_eq!(
            v["domains"]["voucher"].as_str().unwrap().as_bytes(),
            CONSTELLATION_VOUCHER_SIG_DOMAIN
        );
        assert_eq!(
            v["domains"]["roster"].as_str().unwrap().as_bytes(),
            CONSTELLATION_ROSTER_SIG_DOMAIN
        );
        assert_eq!(
            v["domains"]["mesh_sync"].as_str().unwrap().as_bytes(),
            CONSTELLATION_MESH_SYNC_SIG_DOMAIN
        );

        let issuer_pub = B64
            .decode(v["issuer"]["nexus_sig_pub_b64"].as_str().unwrap())
            .unwrap();
        let peer_pub = B64
            .decode(v["peer"]["nexus_sig_pub_b64"].as_str().unwrap())
            .unwrap();

        // Voucher valid / tampered / expired
        let v_env = &v["voucher_valid"]["envelope"];
        assert_eq!(
            String::from_utf8(canonical_json_compact_ascii(&v_env["voucher"]).unwrap()).unwrap(),
            v["voucher_valid"]["canonical_json"].as_str().unwrap()
        );
        assert_eq!(
            verify_constellation_voucher(v_env, &issuer_pub, now, 300).unwrap()["domain"]
                .as_str()
                .unwrap(),
            "alpha.campfire.test"
        );
        assert!(verify_constellation_voucher(&v["voucher_tampered"]["envelope"], &issuer_pub, now, 300).is_err());
        assert!(verify_constellation_voucher(v_env, &issuer_pub, now + 30000, 300).is_err());

        // Roster valid / tampered
        let r_env = &v["roster_valid"]["envelope"];
        assert_eq!(
            String::from_utf8(canonical_json_compact_ascii(&r_env["roster"]).unwrap()).unwrap(),
            v["roster_valid"]["canonical_json"].as_str().unwrap()
        );
        let roster = verify_constellation_mesh_roster(r_env, &issuer_pub, now, 300).unwrap();
        assert_eq!(roster["peers"].as_array().unwrap().len(), 1);
        assert!(verify_constellation_mesh_roster(&v["roster_tampered"]["envelope"], &issuer_pub, now, 300).is_err());

        // Mesh sync valid / tampered
        let s_env = &v["mesh_sync_valid"]["envelope"];
        assert_eq!(
            String::from_utf8(canonical_json_compact_ascii(&s_env["payload"]).unwrap()).unwrap(),
            v["mesh_sync_valid"]["canonical_json"].as_str().unwrap()
        );
        let sync = verify_mesh_sync_payload(&s_env["payload"], &s_env["signature"], &peer_pub, now, 300).unwrap();
        assert_eq!(
            sync["sender_nexus_id"].as_str().unwrap(),
            v["peer"]["nexus_id"].as_str().unwrap()
        );
        let ts_env = &v["mesh_sync_tampered"]["envelope"];
        assert!(verify_mesh_sync_payload(&ts_env["payload"], &ts_env["signature"], &peer_pub, now, 300).is_err());
    }

    #[test]
    fn h2_vault_export_upgrade_after_account_seal() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let reg = KeyHandleRegistry::new();
        let sig_raw = vec![0x11u8; 64];
        let kem_raw = vec![0x22u8; 96];
        let acct_json = serde_json::json!({
            "ik_sig_priv_b64": B64.encode(&sig_raw),
            "dk_kem_priv_b64": B64.encode(&kem_raw),
        })
        .to_string();
        // Simulate app restart: store_list_accounts_sealed registers handles with vault_exportable=false.
        let sealed_acct = reg.seal_account_payload_json(&acct_json).unwrap();
        let acct_val: Value = serde_json::from_str(&sealed_acct).unwrap();
        let sig_h = acct_val["ik_sig_priv_b64"].as_str().unwrap();
        // Before vault unwrap, unsealing vault JSON MUST fail (non-exportable).
        let vault_raw = serde_json::json!({
            "ik_sig_priv_b64": sig_h,
            "dk_kem_priv_b64": acct_val["dk_kem_priv_b64"].as_str().unwrap(),
        });
        assert!(reg.unseal_vault_json(&serde_json::to_vec(&vault_raw).unwrap()).is_err());
        // After proving vault unwrap (seal_vault_json), handle upgrades to vault_exportable=true.
        let raw_vault_for_unwrap = serde_json::json!({
            "ik_sig_priv_b64": B64.encode(&sig_raw),
            "dk_kem_priv_b64": B64.encode(&kem_raw),
        });
        let re_sealed = reg
            .seal_vault_json(&serde_json::to_vec(&raw_vault_for_unwrap).unwrap())
            .unwrap();
        let unsealed = reg.unseal_vault_json(&re_sealed).unwrap();
        let unsealed_val: Value = serde_json::from_slice(&unsealed).unwrap();
        assert_eq!(unsealed_val["ik_sig_priv_b64"].as_str().unwrap(), B64.encode(&sig_raw));
    }

    #[test]
    fn r2_locator_attestation_verifies_and_rejects_tamper() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let (pub_k, priv_k) = sig_keygen().unwrap();
        let fp = hex::encode(sha384_bytes(&pub_k));
        let now = 1_800_000_000i64;
        let att = serde_json::json!({
            "v": 1,
            "domain": "guild.example",
            "community_id": Value::Null,
            "api_base_url": "https://api.guild.example",
            "server_sig_pub": B64.encode(&pub_k),
            "server_sig_fingerprint_sha384": fp,
            "issued_at": now,
            "expires_at": now + 3600,
        });
        let msg = canonical_json_compact_ascii(&att).unwrap();
        let sig = hybrid_sign(&priv_k, CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN, &msg).unwrap();
        let env = serde_json::json!({
            "attestation": att,
            "signature": B64.encode(&sig),
        });
        assert_eq!(
            verify_locator_attestation(&env, now, 300).unwrap()["domain"].as_str(),
            Some("guild.example")
        );
        let mut bad = env.clone();
        bad["attestation"]["api_base_url"] = Value::String("https://evil.other".into());
        assert!(verify_locator_attestation(&bad, now, 300).is_err());
    }

    #[test]
    fn r1_seal_unseal_ratchet_treekem_prekey_and_spqr_handles() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let reg = KeyHandleRegistry::new();
        let (_tk_pub, tk_priv) = kem_keygen().unwrap();
        let (_dx_pub, dx_priv) = x25519_keygen().unwrap();
        let (_pq_pub, pq_priv) = mlkem768_keygen().unwrap();
        let (_opk_x_pub, opk_x_priv) = x25519_keygen().unwrap();
        let (_opk_ml_pub, opk_ml_priv) = mlkem768_keygen().unwrap();
        let rk = [0x33u8; 32];
        let ck = [0x44u8; 32];
        let sk = [0x55u8; 32];

        let payload = serde_json::json!({
            "treekem_states": {
                "ch-1": { "node_privs": { "0": B64.encode(&tk_priv) } }
            },
            "dm_ratchet_states": {
                "dm-1": {
                    "root_key": B64.encode(rk),
                    "send_chain_key": B64.encode(ck),
                    "recv_chain_key": serde_json::Value::Null,
                    "local_dh_priv": B64.encode(&dx_priv),
                    "local_pq_priv": B64.encode(&pq_priv),
                    "prev_local_pq_priv": serde_json::Value::Null,
                    "skipped_keys": { "aa:0:0": B64.encode(sk) }
                }
            },
            "prekey_state": {
                "device_id": "dev-1",
                "signed_prekey_id": 1,
                "spk_x25519_priv_b64": B64.encode(&dx_priv),
                "spk_mlkem_priv_b64": B64.encode(&pq_priv),
                "one_time_prekeys": {
                    "1": {
                        "opk_id": 1,
                        "x25519_priv_b64": B64.encode(&opk_x_priv),
                        "mlkem_priv_b64": B64.encode(&opk_ml_priv),
                    }
                }
            }
        });
        let sealed = reg.seal_account_payload_json(&payload.to_string()).unwrap();
        let sv: Value = serde_json::from_str(&sealed).unwrap();
        assert!(is_handle_b64(sv["treekem_states"]["ch-1"]["node_privs"]["0"].as_str().unwrap()));
        assert!(is_handle_b64(sv["dm_ratchet_states"]["dm-1"]["root_key"].as_str().unwrap()));
        assert!(is_handle_b64(sv["dm_ratchet_states"]["dm-1"]["local_dh_priv"].as_str().unwrap()));
        assert!(is_handle_b64(sv["dm_ratchet_states"]["dm-1"]["local_pq_priv"].as_str().unwrap()));
        assert!(is_handle_b64(sv["dm_ratchet_states"]["dm-1"]["skipped_keys"]["aa:0:0"].as_str().unwrap()));
        assert!(is_handle_b64(sv["prekey_state"]["spk_x25519_priv_b64"].as_str().unwrap()));
        assert!(is_handle_b64(sv["prekey_state"]["spk_mlkem_priv_b64"].as_str().unwrap()));
        assert!(is_handle_b64(sv["prekey_state"]["one_time_prekeys"]["1"]["x25519_priv_b64"].as_str().unwrap()));
        assert!(is_handle_b64(sv["prekey_state"]["one_time_prekeys"]["1"]["mlkem_priv_b64"].as_str().unwrap()));

        let unsealed = reg.unseal_account_payload_json(&sealed).unwrap();
        let uv: Value = serde_json::from_str(&unsealed).unwrap();
        assert_eq!(uv["treekem_states"]["ch-1"]["node_privs"]["0"].as_str().unwrap(), B64.encode(&tk_priv));
        assert_eq!(uv["dm_ratchet_states"]["dm-1"]["root_key"].as_str().unwrap(), B64.encode(rk));
        assert_eq!(uv["dm_ratchet_states"]["dm-1"]["local_dh_priv"].as_str().unwrap(), B64.encode(&dx_priv));
        assert_eq!(uv["dm_ratchet_states"]["dm-1"]["local_pq_priv"].as_str().unwrap(), B64.encode(&pq_priv));
        assert_eq!(uv["prekey_state"]["one_time_prekeys"]["1"]["mlkem_priv_b64"].as_str().unwrap(), B64.encode(&opk_ml_priv));

        // Verify SPQR HKDF step handle helper matches raw HKDF-SHA384 vector.
        let (next_rk_h, new_ck_h) =
            spqr_hkdf_step_handles(&reg, &rk, &ck, b"campfire-dm-dh-ratchet-v1").unwrap();
        assert!(is_handle_b64(&next_rk_h));
        assert!(is_handle_b64(&new_ck_h));
        let mut expected_ikm = Vec::with_capacity(64);
        expected_ikm.extend_from_slice(&rk);
        expected_ikm.extend_from_slice(&ck);
        let expected_okm = hkdf_sha384(&expected_ikm, &[], b"campfire-dm-dh-ratchet-v1", 64).unwrap();
        assert_eq!(&*reg.resolve_sym32_b64(&next_rk_h, 64).unwrap(), &expected_okm[0..32]);
        assert_eq!(&*reg.resolve_sym32_b64(&new_ck_h, 64).unwrap(), &expected_okm[32..64]);
    }

    #[test]
    fn phase26_constellation_and_ratchet_scale_security_audit_checks() {
        use super::constellation::*;
        use super::ratchet_scale::*;
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;
        use serde_json::{json, Value};

        // 2.5: ASCII DEL (0x7f) must be escaped as \u007f for cross-language canonical JSON parity.
        assert_eq!(canonical_json_compact_ascii(&json!("\x7f")).unwrap(), br#""\u007f""#);

        // 2.1, 2.2, 2.3, 2.4: constellation timestamp overflow, negative skew, URL, community_id checks.
        let sha384_hex = |b: &[u8]| hex::encode(sha384_bytes(b));
        let (pub_k, priv_k) = sig_keygen().unwrap();
        let fp = sha384_hex(&pub_k);
        let now = 1_767_225_600i64;
        let bad_ttl_att = json!({
            "v": 1,
            "domain": "guild.example",
            "api_base_url": "https://guild.example",
            "server_sig_pub": B64.encode(&pub_k),
            "server_sig_fingerprint_sha384": fp,
            "community_id": Value::Null,
            "issued_at": i64::MIN,
            "expires_at": i64::MAX,
        });
        let msg = canonical_json_compact_ascii(&bad_ttl_att).unwrap();
        let sig = hybrid_sign(&priv_k, CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN, &msg).unwrap();
        let bad_env = json!({ "attestation": bad_ttl_att, "signature": B64.encode(&sig) });
        assert!(verify_locator_attestation(&bad_env, now, 300).is_err());
        assert!(verify_locator_attestation(&bad_env, now, -1).is_err());

        // Weak URL / bad community_id rejected.
        let bad_url_att = json!({
            "v": 1,
            "domain": "guild.example",
            "api_base_url": "https://user:pass@guild.example?q=1",
            "server_sig_pub": B64.encode(&pub_k),
            "server_sig_fingerprint_sha384": fp,
            "community_id": "not-hex",
            "issued_at": now,
            "expires_at": now + 60,
        });
        let bad_url_env = json!({ "attestation": bad_url_att, "signature": B64.encode(&sig) });
        assert!(verify_locator_attestation(&bad_url_env, now, 300).is_err());

        // Mesh sync overflow & negative skew rejected without panic.
        let bad_sync = json!({
            "v": 1,
            "sender_nexus_id": fp,
            "sender_nexus_url": "https://nexus.example",
            "timestamp": now.wrapping_sub(i64::MIN),
            "nonce": "nonce-12345678",
            "delisted_tombstones": [],
            "locators": [],
        });
        assert!(verify_mesh_sync_payload(&bad_sync, &json!(B64.encode(&sig)), &pub_k, now, 300).is_err());

        // Oversized base64 rejected immediately before signature check.
        let huge_b64 = json!(B64.encode(vec![0u8; 8000]));
        assert!(verify_mesh_sync_payload(&bad_sync, &huge_b64, &pub_k, now, 300).is_err());

        // 1.1, 1.2, 1.3, 1.4, 1.5: ratchet_scale host binding, post-rotation immutable community_id, ISO-8601, strict b64.
        let (s1_pub, s1_priv) = sig_keygen().unwrap();
        let (s2_pub, s2_priv) = sig_keygen().unwrap();
        let (srv_pub, _) = sig_keygen().unwrap();
        let s1_fp = sha384_hex(&s1_pub);
        let s2_fp = sha384_hex(&s2_pub);
        let srv_fp = sha384_hex(&srv_pub);
        let genesis_cid = compute_community_id(1, &[s1_fp.clone()]).unwrap();

        let make_cert = |api_url: &str, issued_at: Value, sig_pad: &str, cid: &str, stewards_pub: &[(&str, &Vec<u8>, &Vec<u8>)]| {
            let mut payload = json!({
                "community_id": cid,
                "issued_at": issued_at,
                "monotonic_seq": 1,
                "new_api_base_url": api_url,
                "new_domain": "new.campfire.example",
                "new_server_sig_fp": srv_fp,
                "new_server_sig_pub": format!("{}{sig_pad}", B64.encode(&srv_pub)),
                "old_domain": "old.campfire.example",
                "reason": "migration",
                "threshold": 1,
            });
            let canon = canonical_json_utf8(&payload).unwrap();
            let sigs: Vec<Value> = stewards_pub
                .iter()
                .map(|(fp_s, _, priv_s)| {
                    let sg = hybrid_sign(priv_s, COMMUNITY_MIGRATION_SIG_DOMAIN, &canon).unwrap();
                    json!({ "steward_fp": fp_s, "signature": B64.encode(&sg) })
                })
                .collect();
            payload["quorum_sigs"] = Value::Array(sigs);
            payload
        };

        // 1.1: mismatched host rejected, subdomain accepted.
        let s2_stewards = json!([{ "steward_sig_pub": B64.encode(&s2_pub), "steward_sig_fp": s2_fp }]);
        let cert_evil = make_cert("https://evil.other.example", json!("2026-12-28T01:05:00Z"), "", &genesis_cid, &[(&s2_fp, &s2_pub, &s2_priv)]);
        let pinned_opts = VerifyMigrationCertOptionsDto {
            expected_community_id: Some(genesis_cid.clone()),
            expected_old_domain: Some("old.campfire.example".into()),
            expected_threshold: Some(1),
            prev_seq: None,
            allow_loopback_http: true,
        };
        assert!(verify_migration_cert(&cert_evil, &s2_stewards, &pinned_opts).is_err());

        // 1.2: rotated steward s2 signing cert with genesis_cid succeeds when expected_community_id + expected_threshold are pinned.
        let cert_sub = make_cert("https://api.new.campfire.example", json!("2026-12-28T01:05:00.123456+00:00"), "", &genesis_cid, &[(&s2_fp, &s2_pub, &s2_priv)]);
        assert!(verify_migration_cert(&cert_sub, &s2_stewards, &pinned_opts).is_ok());

        // Unpinned caller still rejects mismatched steward/community_id.
        let unpinned = VerifyMigrationCertOptionsDto::default();
        assert!(verify_migration_cert(&cert_sub, &s2_stewards, &unpinned).is_err());

        // 1.3: invalid ISO-8601 rejected.
        let cert_bad_ts = make_cert("https://new.campfire.example", json!("not-an-iso-timestamp"), "", &genesis_cid, &[(&s2_fp, &s2_pub, &s2_priv)]);
        assert!(verify_migration_cert(&cert_bad_ts, &s2_stewards, &pinned_opts).is_err());

        // 1.5: leading/trailing whitespace in base64 rejected.
        let cert_ws = make_cert("https://new.campfire.example", json!("2026-12-28T01:05:00Z"), " ", &genesis_cid, &[(&s2_fp, &s2_pub, &s2_priv)]);
        assert!(verify_migration_cert(&cert_ws, &s2_stewards, &pinned_opts).is_err());

        // 1.4: non-string steward_sig_fp rejected.
        let bad_stewards = json!([{ "steward_sig_pub": B64.encode(&s1_pub), "steward_sig_fp": 12345 }]);
        let cert_s1 = make_cert("https://new.campfire.example", json!("2026-12-28T01:05:00Z"), "", &genesis_cid, &[(&s1_fp, &s1_pub, &s1_priv)]);
        assert!(verify_migration_cert(&cert_s1, &bad_stewards, &pinned_opts).is_err());
    }
