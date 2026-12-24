import { useEffect, useMemo, useState } from "react";

type Vulnerability = {
  id: number;
  cve_id: string | null;
  internal_id: string;
  title: string;
  modified_at: string;
};

type Page = {
  items: Vulnerability[];
  total: number;
};

type ReviewItem = {
  id: number;
  vulnerability_id: number;
  reason: string;
  status: string;
};

export default function App() {
  const [items, setItems] = useState<Vulnerability[]>([]);
  const [query, setQuery] = useState("");
  const [product, setProduct] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [reviewItems, setReviewItems] = useState<ReviewItem[]>([]);

  useEffect(() => {
    const load = async () => {
      const params = new URLSearchParams({ page: "1", page_size: "50" });
      if (query) params.set("cve", query);
      if (product) params.set("product", product);
      const response = await fetch(`/api/vulnerabilities?${params}`);
      if (!response.ok) return;
      const page = (await response.json()) as Page;
      setItems(page.items);
    };
    void load();
    const loadReview = async () => {
      const response = await fetch("/api/review/queue");
      if (!response.ok) return;
      setReviewItems((await response.json()) as ReviewItem[]);
    };
    void loadReview();

    const events = new EventSource("/api/stream");
    events.addEventListener("vulnerability", (event) => {
      const item = JSON.parse(event.data) as Vulnerability;
      setItems((current) => [item, ...current.filter((entry) => entry.id !== item.id)].slice(0, 50));
    });
    return () => events.close();
  }, [query, product]);

  const visibleItems = useMemo(
    () => items.filter((item) => !kevOnly || item.cve_id?.toUpperCase().startsWith("CVE-")),
    [items, kevOnly],
  );

  return (
    <main>
      <h1>VulnIntel</h1>
      <section className="filters" aria-label="Vulnerability filters">
        <label>
          CVE
          <input value={query} onChange={(event) => setQuery(event.target.value)} />
        </label>
        <label>
          Product
          <input value={product} onChange={(event) => setProduct(event.target.value)} />
        </label>
        <label>
          <input
            type="checkbox"
            checked={kevOnly}
            onChange={(event) => setKevOnly(event.target.checked)}
          />
          CVE entries
        </label>
      </section>
      <section aria-live="polite" className="feed">
        {visibleItems.map((item) => (
          <article key={item.id}>
            <div>
              <strong>{item.cve_id ?? item.internal_id}</strong>
              <span className="badge official">OFFICIAL</span>
            </div>
            <h2>{item.title}</h2>
            <time dateTime={item.modified_at}>{new Date(item.modified_at).toLocaleString()}</time>
          </article>
        ))}
        {visibleItems.length === 0 && <p>No vulnerability updates match these filters.</p>}
      </section>
      <section aria-labelledby="review-heading" className="review">
        <h2 id="review-heading">Human review queue</h2>
        {reviewItems.map((item) => (
          <article key={item.id}>
            <strong>Vulnerability {item.vulnerability_id}</strong>
            <p>{item.reason}</p>
            <span className="badge review-status">{item.status}</span>
          </article>
        ))}
        {reviewItems.length === 0 && <p>No items require review.</p>}
      </section>
    </main>
  );
}
