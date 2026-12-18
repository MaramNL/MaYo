import { X509Certificate } from 'node:crypto';

export function inspectServerCertificate({
  serverPem,
  caPem,
  hostname = 'localhost',
  now = new Date(),
}) {
  const server = new X509Certificate(serverPem);
  const authority = new X509Certificate(caPem);

  const currentTime = now instanceof Date ? now : new Date(now);
  const timeIsValid = Number.isFinite(currentTime.getTime());

  const dateValid =
    timeIsValid &&
    Number.isFinite(server.validFromDate.getTime()) &&
    Number.isFinite(server.validToDate.getTime()) &&
    currentTime >= server.validFromDate &&
    currentTime <= server.validToDate;

  const caDateValid =
    timeIsValid &&
    Number.isFinite(authority.validFromDate.getTime()) &&
    Number.isFinite(authority.validToDate.getTime()) &&
    currentTime >= authority.validFromDate &&
    currentTime <= authority.validToDate;

  const hostnameValid = server.checkHost(hostname) !== undefined;
  const chainValid =
    authority.ca &&
    caDateValid &&
    authority.verify(authority.publicKey) &&
    server.checkIssued(authority) &&
    server.verify(authority.publicKey);

  return {
    subject: server.subject,
    issuer: server.issuer,
    validFrom: server.validFrom,
    validTo: server.validTo,
    hostnameValid,
    dateValid,
    chainValid,
    valid: Boolean(hostnameValid && dateValid && chainValid),
  };
}