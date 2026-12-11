import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { AssetEvidence } from "./AssetEvidence";
afterEach(cleanup);
it("shows running and stored firmware", () => {
  render(<AssetEvidence component={{ identityKey: "nic", name: "NIC", componentType: "firmware", version: "1.0", properties: [
    { name: "koda:asset:model", value: "Model A" },
    { name: "koda:asset:evidence:running.fw", value: "1.0" },
    { name: "koda:asset:evidence:stored.fw", value: "2.0" },
    { name: "koda:asset:evidence:applicationState", value: "Staged" },
  ] }} />);
  expect(screen.getByText("Model A")).toBeInTheDocument();
  expect(screen.getByText("stored.fw").nextSibling).toHaveTextContent("2.0");
  expect(screen.getByText("보고된 적용 상태").nextSibling).toHaveTextContent("Staged");
});
it("marks missing observations", () => {
  render(<AssetEvidence component={{ identityKey: "a", name: "Device", componentType: "device" }} />);
  expect(screen.getByText("미확인")).toBeInTheDocument();
  expect(screen.getByText("상세 수집 근거가 제공되지 않았습니다.")).toBeInTheDocument();
});
it("limits the panel to device types", () => {
  const { container } = render(<AssetEvidence component={{ identityKey: "lib", name: "Library", componentType: "library" }} />);
  expect(container).toBeEmptyDOMElement();
});
it("shows certificate evidence and cryptoProperties", () => {
  render(<AssetEvidence component={{ identityKey: "cert", name: "X.509 certificate", componentType: "cryptographic-asset", properties: [
    { name: "koda:asset:evidence:weakness", value: "rsa-1024" },
  ], cryptoProperties: { assetType: "certificate", certificateProperties: { notValidAfter: "2027-01-10T03:10:40Z" } } }} />);
  expect(screen.getByText("암호 자산 정보")).toBeInTheDocument();
  expect(screen.getByText("취약 판정").nextSibling).toHaveTextContent("rsa-1024");
  expect(screen.getByText("certificateProperties.notValidAfter").nextSibling).toHaveTextContent("2027-01-10T03:10:40Z");
});
it("shows unlabelled crypto evidence and handles missing cryptoProperties", () => {
  render(<AssetEvidence component={{ identityKey: "tls", name: "TLS protocol", componentType: "cryptographic-asset", cryptoProperties: null, properties: [
    { name: "koda:asset:evidence:configurationPath", value: "etc/nginx/nginx.conf" },
    { name: "koda:asset:evidence:negotiatedCipherSuite", value: "TLS_AES_128_GCM_SHA256" },
  ] }} />);
  expect(screen.getByText("설정 파일").nextSibling).toHaveTextContent("etc/nginx/nginx.conf");
  expect(screen.getByText("negotiatedCipherSuite").nextSibling).toHaveTextContent("TLS_AES_128_GCM_SHA256");
});
