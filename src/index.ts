/**
 * CIDR Calculator
 * Calculate IP ranges from CIDR notation
 *
 * Online tool: https://devtools.at/tools/cidr-calculator
 *
 * @packageDocumentation
 */

function ipToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function intToIp(int: number): string {
  return [
    (int >>> 24) & 0xFF,
    (int >>> 16) & 0xFF,
    (int >>> 8) & 0xFF,
    int & 0xFF
  ].join('.');
}

function cidrToMask(cidr: number): string {
  const mask = (0xFFFFFFFF << (32 - cidr)) >>> 0;
  return intToIp(mask);
}

function maskToCidr(mask: string): number {
  const maskInt = ipToInt(mask);
  return 32 - Math.log2((~maskInt >>> 0) + 1);
}

function getIpClass(ip: string): string {
  const firstOctet = parseInt(ip.split('.')[0]);
  if (firstOctet >= 1 && firstOctet <= 126) return 'A';
  if (firstOctet >= 128 && firstOctet <= 191) return 'B';
  if (firstOctet >= 192 && firstOctet <= 223) return 'C';
  if (firstOctet >= 224 && firstOctet <= 239) return 'D (Multicast)';
  if (firstOctet >= 240 && firstOctet <= 255) return 'E (Reserved)';
  return 'Unknown';
}

function getIpType(ip: string): string {
  const parts = ip.split('.').map(Number);
  const firstOctet = parts[0];
  const secondOctet = parts[1];

  // Loopback
  if (firstOctet === 127) return 'Loopback';

  // Private ranges
  if (firstOctet === 10) return 'Private (RFC 1918)';
  if (firstOctet === 172 && secondOctet >= 16 && secondOctet <= 31) return 'Private (RFC 1918)';
  if (firstOctet === 192 && secondOctet === 168) return 'Private (RFC 1918)';

  // Link-local
  if (firstOctet === 169 && secondOctet === 254) return 'Link-local (APIPA)';

  // Multicast
  if (firstOctet >= 224 && firstOctet <= 239) return 'Multicast';

  // Reserved
  if (firstOctet >= 240) return 'Reserved';

  return 'Public';
}

function toBinaryWithDots(num: number): string {
  const binary = num.toString(2).padStart(32, '0');
  return [
    binary.slice(0, 8),
    binary.slice(8, 16),
    binary.slice(16, 24),
    binary.slice(24, 32)
  ].join('.');
}

function calculateCidr(input: string): CidrResult {
  // Parse input: either "IP/CIDR" or "IP MASK"
  let ip: string;
  let cidr: number;

  if (input.includes('/')) {
    const parts = input.split('/');
    ip = parts[0].trim();
    cidr = parseInt(parts[1].trim());

    if (cidr < 0 || cidr > 32) {
      throw new Error('CIDR prefix must be between 0 and 32');
    }
  } else if (input.includes(' ')) {
    const parts = input.split(' ');
    ip = parts[0].trim();
    const mask = parts[1].trim();

    // Validate mask
    if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(mask)) {
      throw new Error('Invalid subnet mask format');
    }

    cidr = maskToCidr(mask);
  } else {
    throw new Error('Invalid format. Use IP/CIDR (e.g., 192.168.1.0/24) or IP MASK (e.g., 192.168.1.0 255.255.255.0)');
  }

  // Validate IP
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
    throw new Error('Invalid IP address format');
  }

  const octets = ip.split('.').map(Number);
  if (octets.some(o => o < 0 || o > 255)) {
    throw new Error('IP address octets must be between 0 and 255');
  }

  // Calculate network details
  const ipInt = ipToInt(ip);
  const subnetMask = cidrToMask(cidr);
  const maskInt = ipToInt(subnetMask);
  const wildcardMaskInt = (~maskInt) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardMaskInt) >>> 0;

  const totalHosts = Math.pow(2, 32 - cidr);
  const usableHosts = cidr === 32 ? 1 : (cidr === 31 ? 2 : Math.max(0, totalHosts - 2));

  const firstHostInt = cidr === 32 ? networkInt : (cidr === 31 ? networkInt : networkInt + 1);
  const lastHostInt = cidr === 32 ? networkInt : (cidr === 31 ? broadcastInt : broadcastInt - 1);

  return {
    networkAddress: intToIp(networkInt),
    broadcastAddress: intToIp(broadcastInt),
    firstHost: intToIp(firstHostInt),
    lastHost: intToIp(lastHostInt),
    subnetMask,
    wildcardMask: intToIp(wildcardMaskInt),
    totalHosts,
    usableHosts,
    cidrNotation: `${intToIp(networkInt)}/${cidr}`,
    ipClass: getIpClass(ip),
    ipType: getIpType(ip),
    binarySubnetMask: toBinaryWithDots(maskInt)
  };
}

// Export for convenience
export default { encode, decode };
