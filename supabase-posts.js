import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";

const supabase = createClient("PROJECT_URL", "ANON_PUBLIC_KEY");

async function publishPost({ author, title, description, imageUrl }) {
  const { data, error } = await supabase
    .from("posts")
    .insert({
      author_name: author,
      title: title,
      description: description,
      image_url: imageUrl
    })
    .select()
    .single();

  if (error) {
    console.error("فشل النشر:", error.message);
    alert("تعذر النشر: " + error.message);
    return null;
  }
  return data;
}

async function loadPosts() {
  const { data, error } = await supabase
    .from("posts")
    .select("*")
    .order("created_at", { ascending: false });

  if (error) {
    console.error("فشل التحميل:", error.message);
    return [];
  }
  return data;
}

window.publishPost = publishPost;
window.loadPosts = loadPosts;
