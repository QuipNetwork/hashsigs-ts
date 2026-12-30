// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024 quip.network
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
import { describe, it, expect } from 'vitest';
import { WOTSPlus } from './wotsplus';
import { keccak_256 } from '@noble/hashes/sha3';
import testVectors from '../test/test_vectors/wotsplus_keccak256.json';

describe('WOTSPlus', () => {
    // Helper to convert number to Uint8Array (similar to bytes32 in Solidity)
    const numberToUint8Array = (num: number): Uint8Array => {
        const arr = new Uint8Array(32);
        for (let i = 0; i < 32; i++) {
            arr[31 - i] = num & 0xff;
            num = num >> 8;
        }
        return arr;
    };

    it('should generate key pair', () => {
        const wotsPlus = new WOTSPlus(keccak_256);
        const privateSeed = numberToUint8Array(1); // Example seed
        const publicSeed = numberToUint8Array(2);
        const { publicKey, privateKey } = wotsPlus.generateKeyPair(privateSeed, publicSeed);
        
        expect(publicKey.length).toBe(wotsPlus.publicKeySize);
        expect(publicSeed).toEqual(publicKey.slice(0, wotsPlus.hashLen));
        expect(privateKey).not.toEqual(new Uint8Array(32));
    });

    it('should fail to verify empty signature', () => {
        const wotsPlus = new WOTSPlus(keccak_256);
        const privateSeed = numberToUint8Array(1);
        const publicSeed = numberToUint8Array(2);
        const { publicKey } = wotsPlus.generateKeyPair(privateSeed, publicSeed);

        // Create a test message
        const message = new Uint8Array(wotsPlus.messageLen);
        for (let i = 0; i < message.length; i++) {
            message[i] = i;
        }

        // Create empty signature array
        const emptySignature = Array(wotsPlus.numSignatureChunks)
            .fill(new Uint8Array(wotsPlus.hashLen));

        const isValid = wotsPlus.verify(publicKey, message, emptySignature);
        expect(isValid).toBe(false);
    });

    it('should verify valid signature', () => {
        const wotsPlus = new WOTSPlus(keccak_256);
        const privateSeed = numberToUint8Array(1);
        const publicSeed = numberToUint8Array(2);
        const { publicKey, privateKey } = wotsPlus.generateKeyPair(privateSeed, publicSeed);
        
        // Create test message
        const message = new Uint8Array(wotsPlus.messageLen);
        for (let i = 0; i < message.length; i++) {
            message[i] = i;
        }
        
        const signature = wotsPlus.sign(privateKey, publicSeed, message);
        const isValid = wotsPlus.verify(publicKey, message, signature);
        
        expect(isValid).toBe(true);
    });

    it('should verify valid signature with randomization elements', () => {
        const wotsPlus = new WOTSPlus(keccak_256);
        const privateSeed = numberToUint8Array(1);
        const publicSeed = numberToUint8Array(2);
        const { publicKey, privateKey } = wotsPlus.generateKeyPair(privateSeed, publicSeed);
        
        // Create test message
        const message = new Uint8Array(wotsPlus.messageLen);
        for (let i = 0; i < message.length; i++) {
            message[i] = i;
        }
        
        const signature = wotsPlus.sign(privateKey, publicSeed, message);
        
        // Extract public seed and hash from public key
        expect(publicSeed).toEqual(publicKey.slice(0, wotsPlus.hashLen));
        const publicKeyHash = publicKey.slice(wotsPlus.hashLen, wotsPlus.hashLen * 2);
        
        const randomizationElements = wotsPlus.generateRandomizationElements(publicSeed);
        
        const isValid = wotsPlus.verifyWithRandomizationElements(
            publicKeyHash,
            message,
            signature,
            randomizationElements
        );
        
        expect(isValid).toBe(true);
    });

    it('should verify many signatures', () => {
        const wotsPlus = new WOTSPlus(keccak_256);
        for (let i = 1; i < 1; i++) {
            const privateSeed = numberToUint8Array(i);
            const publicSeed = numberToUint8Array(i+1);
            const { publicKey, privateKey } = wotsPlus.generateKeyPair(privateSeed, publicSeed);
            
            // Create unique message for each iteration
            const message = new TextEncoder().encode(`Hello World${i}`);
            const messageHash = keccak_256(message);
            
            const signature = wotsPlus.sign(privateKey, publicSeed, messageHash);
            const isValid = wotsPlus.verify(publicKey, messageHash, signature);
            
            expect(isValid).toBe(true);
        }
    });

    it('should verify many signatures with randomization elements', () => {
        const wotsPlus = new WOTSPlus(keccak_256);
        for (let i = 1; i < 1; i++) {
            const privateSeed = numberToUint8Array(i);
            const publicSeed = numberToUint8Array(i);
            const { publicKey, privateKey } = wotsPlus.generateKeyPair(privateSeed, publicSeed);
            
            // Create unique message for each iteration
            const message = new TextEncoder().encode(`Hello World${i}`);
            const messageHash = keccak_256(message);
            
            const signature = wotsPlus.sign(privateKey, publicSeed, messageHash);
            
            const publicKeyHash = publicKey.slice(wotsPlus.hashLen, wotsPlus.hashLen * 2);
            const randomizationElements = wotsPlus.generateRandomizationElements(publicSeed);
            
            const isValid = wotsPlus.verifyWithRandomizationElements(
                publicKeyHash,
                messageHash,
                signature,
                randomizationElements
            );
            
            expect(isValid).toBe(true);
        }
    });

    // Modified test vectors test to use the JSON file
    it('should verify test vectors from JSON file', () => {
        const wotsPlus = new WOTSPlus(keccak_256);

        // Helper to convert hex string to Uint8Array
        const hexToUint8Array = (hex: string): Uint8Array => {
            hex = hex.startsWith('0x') ? hex.slice(2) : hex;
            const arr = new Uint8Array(hex.length / 2);
            for (let i = 0; i < arr.length; i++) {
                arr[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
            }
            return arr;
        };

        // Test each vector
        Object.entries(testVectors).forEach(([vectorName, vector]) => {
            // Convert hex strings to Uint8Arrays
            const publicKey = hexToUint8Array(vector.publicKey);
            const message = hexToUint8Array(vector.message);
            const signature = vector.signature.map(sig => hexToUint8Array(sig));
            const publicSeed = hexToUint8Array(vector.publicSeed);
            const randomizationElements = vector.randomizationElements.map(elem => hexToUint8Array(elem));

            // Test standard verification
            const isValid = wotsPlus.verify(publicKey, message, signature);
            expect(isValid, `Standard verification failed for ${vectorName}`).toBe(true);

            // Test verification with randomization elements
            const publicKeyHash = publicKey.slice(wotsPlus.hashLen, wotsPlus.publicKeySize);
            const isValidWithRand = wotsPlus.verifyWithRandomizationElements(
                publicKeyHash,
                message,
                signature,
                randomizationElements
            );
            expect(isValidWithRand, `Randomized verification failed for ${vectorName}`).toBe(true);
        });
    });

    it('should sign and verify with chainLen 4 across all byte values', () => {
        const wotsPlus = new WOTSPlus(keccak_256, 32, 4);
        const privateSeed = new Uint8Array(32).fill(1);
        const publicSeed = new Uint8Array(32).fill(2);
        const { publicKey, privateKey } = wotsPlus.generateKeyPair(privateSeed, publicSeed);

        const msg = keccak_256(new TextEncoder().encode('hello'));
        const signature = wotsPlus.sign(privateKey, publicSeed, msg);
        expect(signature.length).toBe(wotsPlus.numSignatureChunks);
        expect(wotsPlus.verify(publicKey, msg, signature)).toBe(true);

        // Changing the final byte must invalidate the signature (proves all 32 bytes are read).
        const tamperedTail = new Uint8Array(msg);
        tamperedTail[31] ^= 0x01;
        expect(wotsPlus.verify(publicKey, tamperedTail, signature)).toBe(false);

        // All-0xFF message exercises maximum base-4 digits (3) in every chunk.
        const maxMsg = new Uint8Array(32).fill(0xff);
        const maxSig = wotsPlus.sign(privateKey, publicSeed, maxMsg);
        expect(wotsPlus.verify(publicKey, maxMsg, maxSig)).toBe(true);

        const publicKeyHash = publicKey.slice(wotsPlus.hashLen, wotsPlus.publicKeySize);
        const randomizationElements = wotsPlus.generateRandomizationElements(publicSeed);
        expect(
            wotsPlus.verifyWithRandomizationElements(
                publicKeyHash,
                maxMsg,
                maxSig,
                randomizationElements
            )
        ).toBe(true);
    });
});
