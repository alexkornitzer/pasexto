defmodule Support.Helpers do
  def fetch_vectors(prefix) do
    <<v::binary-size(1), _::binary>> = prefix
    path = File.cwd!() <> "/test/vectors/v#{v}.json"
    data = File.read!(path) |> :json.decode()
    vectors = data["tests"]

    Enum.filter(vectors, &String.starts_with?(&1["name"], prefix))
    |> case do
      [] -> raise("no test vectors for prefix #{prefix}")
      v -> v
    end
  end
end
