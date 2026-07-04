#!/usr/bin/env node

import { randomInt } from 'crypto';

// --- visit https://passwords.jsmalls.net for detailed information about the security of these passwords. ---
// --- the time required to crack passwords created with this tool would be measured in years that are practically infinite. ---

// character sets
const charset = `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789?!@#$&(){}[]/*:;-_="'|+%~`;

const lower = 'abcdefghijklmnopqrstuvwxyz';
const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const numbers = '0123456789';
const symbols = `?!@#$&():-_*{}[]"'|/=+%~`;
const colons = ';:';

// password length from CLI argument, defaults to 48
const length = Number(process.argv[2]) || 48;

/**
 * Cryptographically secure random integer in [0, max)
 */
const getSecureRandomInt = (max) => randomInt(max);

/**
 * Pick a random character from a string
 */
const getRandomChar = (str) => {
  return str[getSecureRandomInt(str.length)];
};

/**
 * Fisher-Yates shuffle using cryptographic randomness
 */
const shuffleArray = (array) => {
  for (let i = array.length - 1; i > 0; i--) {
    const j = getSecureRandomInt(i + 1);
    [array[i], array[j]] = [array[j], array[i]];
  }
  return array;
};

const generatePassword = (len = 48) => {
  const passwordChars = [];

  // guaranteed inclusions
  passwordChars.push(getRandomChar(lower));
  passwordChars.push(getRandomChar(upper));
  passwordChars.push(getRandomChar(numbers));
  passwordChars.push(getRandomChar(symbols));
  passwordChars.push(getRandomChar(symbols));

  // force colon inclusion
  passwordChars.push(':');
  passwordChars.push(getRandomChar(colons));

  const minLength = passwordChars.length;
  const finalLength = Math.max(len, minLength);

  for (let i = passwordChars.length; i < finalLength; i++) {
    passwordChars.push(charset[getSecureRandomInt(charset.length)]);
  }

  return shuffleArray(passwordChars).join('');
};

console.log(generatePassword(length));
