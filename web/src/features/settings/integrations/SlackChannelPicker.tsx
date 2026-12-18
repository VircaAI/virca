// SPDX-License-Identifier: AGPL-3.0-only

import { useId, useState } from "react";
import type { Channel } from "../../../api/chat";
import { Input, Label, Select } from "../../../components/ui/Input";

export function SlackChannelPicker({
  channels,
  value,
  onChange,
  searchable = false,
}: {
  channels: Channel[];
  value: string;
  onChange: (id: string, channel?: Channel) => void;
  searchable?: boolean;
}) {
  const [search, setSearch] = useState("");
  const id = useId();
  const current = value.trim();
  const options = channels.filter(
    (c) => c.id === current || ("#" + c.name + " " + c.id).toLowerCase().includes(search.trim().toLowerCase()),
  );
  function update(value: string) {
    onChange(
      value,
      channels.find((c) => c.id === value.trim()),
    );
  }
  return (
    <>
      {searchable && (
        <div>
          <Label htmlFor={id + "filter"}>Find channel</Label>
          <Input
            id={id + "filter"}
            placeholder="Filter #name or ID"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      )}
      <div className="min-w-0">
        <Label htmlFor={id}>Channel</Label>
        <Select id={id} value={current} onChange={(e) => update(e.target.value)}>
          <option value="">-- pick channel or enter ID --</option>
          {current && !options.some((c) => c.id === current) && <option value={current}>{current}</option>}
          {options.map((c) => (
            <option key={c.id} value={c.id}>
              {c.is_private && "[private] "}#{c.name} ({c.id})
            </option>
          ))}
        </Select>
      </div>
      <div>
        <Label htmlFor={id + "channel"}>Channel id</Label>
        <Input id={id + "channel"} value={value} onChange={(e) => update(e.target.value)} placeholder="C0123ABCD" />
      </div>
    </>
  );
}
